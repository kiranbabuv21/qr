# GhostLink AI

GhostLink AI is a local, AI-assisted QR code security scanner. It decodes QR images in the backend, classifies payloads, performs URL rule analysis, resolves DNS safely, and runs a lightweight Logistic Regression model for URL risk inference.

## Requirements

- Node.js 20+
- Python 3.11+

## Run locally

### Backend

```powershell
cd backend
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

The frontend selects the backend using the page hostname (`localhost` or
`127.0.0.1`). If the backend runs elsewhere, set `VITE_API_URL` to its
`/api` base URL and include the frontend origin in `CORS_ORIGINS`.

## API

- `POST /api/scan/image` — decode and analyze an image
- `POST /api/scan/url` — analyze a URL
- `POST /api/scan/payload` — classify and analyze a decoded payload
- `GET /api/history` — list local scan history
- `DELETE /api/history/{id}` — delete one record
- `DELETE /api/history` — clear history
- `GET /api/model/status` — model status
- `GET /api/health` — service health

FastAPI documentation is available at `http://localhost:8000/docs`.

## Model training

The application decodes supplied QR images locally and trains its URL classifier from the folder labels. Put image files in folders named with `benign` or `malicious` under `dataset/`, then run:

```powershell
cd backend
python -m scripts.train_model --dataset-dir ..\dataset
python -m pytest
```

For a faster training run on large folders, limit the number of images sampled
per folder (the sample is deterministic):

```powershell
python -m scripts.train_model --dataset-dir ..\dataset --max-images-per-folder 5000
```

Training never visits decoded URLs. It excludes invalid/non-URL payloads and duplicate samples, compares Logistic Regression, Decision Tree, Random Forest and HistGradientBoosting, and groups train/validation/test splits by registrable domain. The held-out metrics are written to `backend/reports/model_evaluation.json`, and the selected estimator is saved to `backend/models/url_model.joblib`. Dataset labels are inferred from folder names; provenance and licensing are not verified. Do not treat the supplied-data metrics as a real-world accuracy guarantee.

## Privacy and safety

- Camera permission is requested only after the user starts camera scanning.
- Uploaded images are size-limited to 10 MB.
- No URL is opened automatically.
- High-risk destinations are blocked by default.
- History is optional and authentication-like URL parameters are redacted.
- Private, loopback, link-local, and reserved DNS results are blocked from external inspection.
- No third-party reputation key is required.
