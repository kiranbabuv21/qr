import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, UploadFile, File, Query
from pydantic import BaseModel

from app.database.store import save_scan, list_scans, delete_scan, clear_scans
from app.ml.payloads import extract_http_url
from app.ml.model_manager import model_status
from app.scanner.qr_scanner import decode_qr
from app.security.analyzer import analyze_url, classify_payload

router = APIRouter()


class PayloadRequest(BaseModel):
    payload: str
    retain_history: bool = True


class UrlRequest(BaseModel):
    url: str
    retain_history: bool = True


def redact_url(url: str) -> str:
    value = url
    for sensitive in ("token=", "access_token=", "session=", "password=", "key=", "auth="):
        value = value.replace(sensitive, "[redacted]=")
    return value


def build_payload_result(payload: str, retain_history: bool) -> dict:
    extracted_url, url_truncated = extract_http_url(payload)
    payload_type = "URL" if extracted_url else classify_payload(payload)
    result: dict = {
        "scan_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "payload": payload,
        "extracted_url": extracted_url,
        "url_truncated": url_truncated,
        "payload_type": payload_type,
        "scan_status": "completed",
    }

    if payload_type == "URL":
        try:
            analysis = analyze_url(extracted_url or payload)
            indicators = analysis["indicators"]
            if url_truncated:
                indicators.append(
                    "The QR payload contains a shortened URL; analysis uses only the visible portion."
                )
            result.update({
                "risk_level": analysis["risk_level"],
                "risk_score": analysis["risk_score"],
                "explanation": analysis["explanation"],
                "url": analysis["normalized"],
                "domain": analysis["normalized"]["registrable_domain"],
                "indicators": indicators,
                "domain_intelligence": analysis["domain_intelligence"],
                "model": analysis["model"],
                "prediction": analysis["model"]["prediction"],
                "confidence": analysis["model"]["confidence"],
                "analysis_method": analysis["analysis_method"],
                "features": analysis["features"],
                "redirect": {"status": "not requested", "redirect_count": 0, "final_destination": None},
                "qr_image": None,
            })
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    else:
        result.update({
            "risk_level": "UNABLE TO VERIFY",
            "risk_score": 0,
            "explanation": "This QR payload is not a URL. It was decoded without executing it.",
            "url": None,
            "domain": None,
            "prediction": "not_applicable",
            "confidence": None,
            "analysis_method": "payload-only",
            "indicators": [],
            "domain_intelligence": {"status": "not applicable", "message": "This payload is not a web URL."},
            "model": {
                "probability": None,
                "confidence": None,
                "label": "not applicable",
                "prediction": "not_applicable",
                "method": "payload-only",
                "model_type": "none",
                "dataset_status": "not applicable",
            },
            "features": {},
            "redirect": {"status": "not applicable", "redirect_count": 0, "final_destination": None},
            "qr_image": None,
        })

    if retain_history:
        history_payload = {**result}
        history_payload["payload"] = redact_url(payload)
        save_scan(result["scan_id"], result["created_at"], payload_type,
                  result["domain"], result["risk_level"], result["risk_score"],
                  result["scan_status"], history_payload)
    return result


@router.get("/health")
def health():
    return {"status": "ok", "service": "GhostLink AI"}


@router.get("/model/status")
def model_status_route():
    return model_status()


@router.post("/scan/payload")
def scan_payload(request: PayloadRequest):
    if not request.payload.strip():
        raise HTTPException(status_code=400, detail="The payload cannot be empty.")
    if len(request.payload) > 10000:
        raise HTTPException(status_code=413, detail="The payload is too large.")
    return build_payload_result(request.payload.strip(), request.retain_history)


@router.post("/scan/url")
def scan_url(request: UrlRequest):
    if not request.url.strip():
        raise HTTPException(status_code=400, detail="A URL is required.")
    if len(request.url) > 10000:
        raise HTTPException(status_code=413, detail="The URL is too large.")
    return build_payload_result(request.url.strip(), request.retain_history)


@router.post("/scan/image")
async def scan_image(file: UploadFile = File(...), retain_history: bool = Query(True)):
    if not file.content_type or not file.content_type.lower().startswith("image/"):
        raise HTTPException(status_code=415, detail="Only PNG, JPG, JPEG, or WEBP images are supported.")
    image_bytes = await file.read()
    if len(image_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="The image exceeds the 10 MB limit.")
    scan = decode_qr(image_bytes)
    if not scan["found"]:
        return {
            "scan_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "scan_status": "decode_failed",
            "payload": None,
            "extracted_url": None,
            "url_truncated": False,
            "payload_type": "Unsupported",
            "risk_level": "UNABLE TO VERIFY",
            "risk_score": 0,
            "prediction": "unavailable",
            "confidence": None,
            "analysis_method": "none",
            "explanation": scan["error"],
            "indicators": [scan["error"]],
            "qr_image": scan,
            "multiple": [],
        }

    payload = scan["payloads"][0]
    result = build_payload_result(payload, retain_history)
    result["scan_status"] = "completed"
    result["multiple"] = scan["payloads"]
    result["qr_image"] = scan
    return result


@router.get("/history")
def history(search: str = "", risk: str = ""):
    return {"items": list_scans(search, risk)}


@router.delete("/history/{scan_id}")
def delete_history(scan_id: str):
    if not delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return {"deleted": True}


@router.delete("/history")
def clear_history():
    clear_scans()
    return {"cleared": True}
