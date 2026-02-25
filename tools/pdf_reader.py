# tools/pdf_reader.py
"""
PDF reader with optional OCR fallback.
- Primary: PyPDF2 text extraction
- Fallback: pytesseract OCR on page images (requires pdf2image + poppler) OR alternative OCR if configured.
"""

from pathlib import Path
from PyPDF2 import PdfReader
import os
from typing import List

# optional OCR
try:
    import pytesseract
    OCR_AVAILABLE = True
except Exception:
    OCR_AVAILABLE = False

# optional pdf->image
try:
    from pdf2image import convert_from_path
    PDF2IMAGE_AVAILABLE = True
except Exception:
    PDF2IMAGE_AVAILABLE = False

# If tesseract binary is in a custom location, you can set this env var or .env TESSERACT_CMD
TESSERACT_CMD = os.getenv("TESSERACT_CMD")
if TESSERACT_CMD and OCR_AVAILABLE:
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_CMD

def extract_text_from_pdf(path: str) -> str:
    """
    Extracts text from PDF using PyPDF2. If pages return empty text and
    PDF2IMAGE + pytesseract are available, runs OCR per page.
    Returns the concatenated text.
    """
    p = Path(path)
    if not p.exists():
        return ""

    reader = PdfReader(str(p))
    texts: List[str] = []
    need_ocr_pages = []

    for i, page in enumerate(reader.pages):
        try:
            page_text = page.extract_text() or ""
        except Exception:
            page_text = ""
        if page_text.strip():
            texts.append(page_text)
        else:
            need_ocr_pages.append(i)
            texts.append("")  # placeholder

    # If some pages need OCR and we have the tools, attempt OCR
    if need_ocr_pages and OCR_AVAILABLE and PDF2IMAGE_AVAILABLE:
        try:
            # convert only needed pages to save memory
            images = convert_from_path(str(p), first_page=1, last_page=len(reader.pages))
            for idx in need_ocr_pages:
                if idx < len(images):
                    img = images[idx]
                    ocr_text = pytesseract.image_to_string(img)
                    texts[idx] = ocr_text
        except Exception:
            # fallback: try OCR on whole document (slower)
            try:
                images = convert_from_path(str(p))
                for idx in need_ocr_pages:
                    if idx < len(images):
                        texts[idx] = pytesseract.image_to_string(images[idx])
            except Exception:
                pass

    # If OCR available but pdf2image not available, we can't do images -> OCR
    # Return concatenated text (may contain empty strings for scanned pages)
    return "\n\n".join([t for t in texts if t and t.strip()])
