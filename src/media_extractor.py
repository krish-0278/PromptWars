"""In-memory QR code decoding and optional OCR extraction for ScamShield.

Validates uploaded PNG/JPG images strictly in memory (file size cap, Pillow
pixel limit, no disk writes), decodes QR codes via OpenCV QRCodeDetector,
handles missing/multiple/blurry QR cases, and cleanly degrades if Tesseract
is unavailable on the host machine.
"""

from __future__ import annotations

import io
import shutil
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import pytesseract
from PIL import Image, ImageOps, UnidentifiedImageError

ALLOWED_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg"})
ALLOWED_PIL_FORMATS = frozenset({"PNG", "JPEG"})
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_IMAGE_PIXELS = 4_000_000        # 4 megapixels cap against decompression bombs
BLUR_LAPLACIAN_THRESHOLD = 40.0

OCR_UNAVAILABLE_MESSAGE = (
    "Screenshot text reading isn't available on this machine. Use QR or paste text."
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_QR_DIR = _REPO_ROOT / "demo_qr"
DEMO_QR_SPECS: dict[str, tuple[str, str]] = {
    "1_fake_upi_payment.png": (
        "upi://pay?pa=bescom.billdesk@okicici&pn=BESCOM%20Urgent%20Disconnection"
        "&am=1950.00&cu=INR&tn=Pay%20immediately%20or%20power%20cut%20tonight",
        "Fake UPI payment request (BESCOM disconnection trap)",
    ),
    "2_fake_kyc_link.png": (
        "https://sbi-kyc-update.xyz/verify",
        "Fake SBI KYC phishing link (young .xyz domain)",
    ),
    "3_legit_sbi_qr.png": (
        "https://sbi.co.in",
        "Legitimate official SBI website QR",
    ),
}


def is_tesseract_available() -> bool:
    """Return True only if the Tesseract binary is installed and reachable."""
    return shutil.which("tesseract") is not None


def validate_and_load_image(file_bytes: bytes, filename: str = "") -> tuple[Image.Image | None, str | None]:
    """Validate extension, byte size, image format, and pixel count strictly in memory."""
    if not file_bytes:
        return None, "Uploaded file is empty."

    if len(file_bytes) > MAX_UPLOAD_BYTES:
        mb_limit = MAX_UPLOAD_BYTES // (1024 * 1024)
        return None, f"File exceeds the {mb_limit} MB size limit."

    if filename:
        ext = Path(filename).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            return None, "Unsupported file type. Only PNG and JPG/JPEG images are allowed."

    prev_max = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        # Image.open() reads only the image header lazily; validate format and pixel
        # dimensions BEFORE calling convert() or decoding full pixel buffers.
        with Image.open(io.BytesIO(file_bytes)) as img:
            if img.format not in ALLOWED_PIL_FORMATS:
                return None, "Invalid image format. Only PNG and JPEG images are allowed."
            width, height = img.size
            if width * height > MAX_IMAGE_PIXELS:
                return None, f"Image resolution ({width}x{height}) exceeds the 4 megapixel limit."
            loaded = ImageOps.exif_transpose(img).convert("RGB")
            return loaded, None
    except Image.DecompressionBombError:
        return None, "Image exceeds safe pixel limits and was rejected."
    except (UnidentifiedImageError, OSError):
        return None, "Could not read image. Please upload a valid PNG or JPG file."
    finally:
        Image.MAX_IMAGE_PIXELS = prev_max


def _laplacian_sharpness(gray: np.ndarray) -> float:
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def decode_qr_from_bytes(file_bytes: bytes, filename: str = "") -> dict[str, Any]:
    """Decode zero, one, or multiple QR codes from validated image bytes in memory."""
    pil_img, err = validate_and_load_image(file_bytes, filename=filename)
    if err or pil_img is None:
        return {"status": "invalid", "payloads": [], "message": err or "Invalid image."}

    rgb = np.array(pil_img)
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    sharpness = _laplacian_sharpness(gray)

    detector = cv2.QRCodeDetector()
    ok, decoded_info, points, _ = detector.detectAndDecodeMulti(gray)
    payloads = [p.strip() for p in (decoded_info or []) if isinstance(p, str) and p.strip()]

    # Fallback single-QR decode on high-contrast/upscaled gray if multi-decode missed one
    if not payloads:
        single_val, single_pts, _ = detector.detectAndDecode(gray)
        if single_val and single_val.strip():
            payloads = [single_val.strip()]
            points = single_pts

    # Deduplicate preserving order
    unique_payloads: list[str] = []
    for p in payloads:
        if p not in unique_payloads:
            unique_payloads.append(p)

    if len(unique_payloads) > 1:
        return {
            "status": "multiple",
            "payloads": unique_payloads,
            "message": f"Found {len(unique_payloads)} QR codes in this image. Review every decoded payload below before trusting any.",
        }

    if len(unique_payloads) == 1:
        return {
            "status": "ok",
            "payloads": unique_payloads,
            "message": "Decoded 1 QR code (shown below as untrusted text; never auto-opened).",
        }

    # No payload decoded: check if image is blurry or if a QR box was spotted but unreadable
    qr_box_found = points is not None and len(points) > 0
    if sharpness < BLUR_LAPLACIAN_THRESHOLD or qr_box_found:
        return {
            "status": "blurry",
            "payloads": [],
            "message": "The image appears blurry or low-contrast, so the QR code could not be decoded. Upload a sharper image or paste the text/link.",
        }

    return {
        "status": "not_found",
        "payloads": [],
        "message": "No QR code was found in this image. Try a clearer crop or paste the text/link directly.",
    }


def extract_text_ocr_from_bytes(file_bytes: bytes, filename: str = "") -> dict[str, Any]:
    """Extract screenshot text via Tesseract if available; otherwise return clear fallback."""
    if not is_tesseract_available():
        return {
            "status": "unavailable",
            "text": "",
            "message": OCR_UNAVAILABLE_MESSAGE,
        }

    pil_img, err = validate_and_load_image(file_bytes, filename=filename)
    if err or pil_img is None:
        return {"status": "invalid", "text": "", "message": err or "Invalid image."}

    try:
        text = pytesseract.image_to_string(pil_img).strip()
        if not text:
            return {
                "status": "empty",
                "text": "",
                "message": "No readable text was detected in the screenshot. Try cropping closer or pasting the message.",
            }
        return {
            "status": "ok",
            "text": text,
            "message": "Text extracted from screenshot. Verify it below before relying on the verdict.",
        }
    except Exception as exc:
        return {
            "status": "error",
            "text": "",
            "message": f"OCR failed ({exc}). Please paste the message text directly.",
        }


def generate_demo_qr_codes(output_dir: Path = DEMO_QR_DIR) -> list[Path]:
    """Generate 3 large, high-contrast fictional demo QR PNGs for hackathon testing."""
    import qrcode

    output_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    for filename, (payload, _) in DEMO_QR_SPECS.items():
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_H,
            box_size=12,
            border=4,
        )
        qr.add_data(payload)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        out_path = output_dir / filename
        img.save(out_path)
        created.append(out_path)
    return created


if __name__ == "__main__":
    paths = generate_demo_qr_codes()
    for p in paths:
        print(f"Generated {p}")
