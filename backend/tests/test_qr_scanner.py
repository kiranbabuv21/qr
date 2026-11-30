import cv2

from app.scanner.qr_scanner import decode_qr


def _encoded_qr(payload: str) -> bytes:
    image = cv2.QRCodeEncoder_create().encode(payload)
    success, encoded = cv2.imencode(".png", image)
    assert success
    return encoded.tobytes()


def test_decodes_single_qr_code():
    result = decode_qr(_encoded_qr("https://example.com"))
    assert result["found"] is True
    assert result["payloads"] == ["https://example.com"]


def test_decodes_rotated_qr_code():
    image = cv2.QRCodeEncoder_create().encode("https://example.org")
    rotated = cv2.rotate(image, cv2.ROTATE_90_CLOCKWISE)
    success, encoded = cv2.imencode(".png", rotated)
    assert success

    result = decode_qr(encoded.tobytes())
    assert result["found"] is True
    assert result["payloads"] == ["https://example.org"]


def test_rejects_non_image_bytes():
    result = decode_qr(b"not an image")
    assert result["found"] is False
    assert result["error"] == "The uploaded file is not a readable image."
