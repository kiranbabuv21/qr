import cv2
import numpy as np


def decode_qr(image_bytes: bytes) -> dict:
    np_arr = np.frombuffer(image_bytes, np.uint8)
    image = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if image is None:
        return {"found": False, "count": 0, "payloads": [], "error": "The uploaded file is not a readable image."}

    height, width = image.shape[:2]
    if height * width > 40_000_000:
        return {
            "found": False,
            "count": 0,
            "payloads": [],
            "error": "The image dimensions are too large to process safely.",
        }

    max_dimension = max(height, width)
    if max_dimension > 2400:
        scale = 2400 / max_dimension
        image = cv2.resize(
            image,
            (round(width * scale), round(height * scale)),
            interpolation=cv2.INTER_AREA,
        )

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    if min(gray.shape) < 500:
        scale = min(3.0, 500 / min(gray.shape))
        gray = cv2.resize(
            gray,
            (round(gray.shape[1] * scale), round(gray.shape[0] * scale)),
            interpolation=cv2.INTER_NEAREST,
        )
    quiet_zone = max(12, round(min(gray.shape) * 0.04))
    gray = cv2.copyMakeBorder(
        gray,
        quiet_zone,
        quiet_zone,
        quiet_zone,
        quiet_zone,
        cv2.BORDER_CONSTANT,
        value=255,
    )

    variants = [gray]
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    variants.append(clahe.apply(gray))
    _, threshold = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    variants.append(threshold)
    adaptive = cv2.adaptiveThreshold(
        gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 5
    )
    variants.append(adaptive)

    payloads: list[str] = []
    for base_variant in variants:
        for rotation in (
            None,
            cv2.ROTATE_90_CLOCKWISE,
            cv2.ROTATE_180,
            cv2.ROTATE_90_COUNTERCLOCKWISE,
        ):
            variant = base_variant if rotation is None else cv2.rotate(base_variant, rotation)
            detector = cv2.QRCodeDetector()
            try:
                multi_result = detector.detectAndDecodeMulti(variant)
                found, decoded = multi_result[0], multi_result[1]
                if found:
                    payloads.extend(
                        payload for payload in decoded
                        if payload and payload not in payloads
                    )
            except (cv2.error, ValueError, TypeError):
                pass

            if not payloads:
                try:
                    decoded, _, _ = detector.detectAndDecode(variant)
                    if decoded:
                        payloads.append(decoded)
                except (cv2.error, ValueError, TypeError):
                    pass
            if payloads:
                break
        if payloads:
            break

    if not payloads:
        mean = float(np.mean(gray))
        laplacian = float(cv2.Laplacian(gray, cv2.CV_64F).var())
        if laplacian < 35:
            reason = "The image appears blurred or low contrast."
        elif len(image_bytes) > 7 * 1024 * 1024:
            reason = "The image is too large for reliable browser processing."
        else:
            reason = "No decodable QR code was found. Try a brighter, closer, unblocked image."
        return {
            "found": False,
            "count": 0,
            "payloads": [],
            "error": reason,
            "image_quality": {"mean_luminance": round(mean, 2), "laplacian_variance": round(laplacian, 2)},
        }

    mean = float(np.mean(gray))
    laplacian = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    return {
        "found": True,
        "count": len(payloads),
        "payloads": payloads,
        "error": None,
        "image_quality": {"mean_luminance": round(mean, 2), "laplacian_variance": round(laplacian, 2)},
    }
