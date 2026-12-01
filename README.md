# GhostLink AI

GhostLink AI is a local, AI-assisted QR code security scanner. It decodes QR images in the backend, classifies payloads, performs URL rule analysis, resolves DNS safely, and uses the latest locally trained scikit-learn model for URL risk inference.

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

## Deploy to Vercel

The repository is a monorepo with separate `frontend/` and `backend/`
directories. Deploy them as **two Vercel projects** from the same Git
repository. Do not move the folders: configure each project's Root Directory
instead. The backend entrypoint is `backend/index.py`; its Vercel config includes
the trained model and excludes local data, tests, and training scripts.

### 1. Push the repository to GitHub

Make sure `backend/models/url_model.joblib` is committed. Do not commit the
large `dataset/` folders, local SQLite database, `.env`, or API secrets.

### 2. Deploy the backend

1. In Vercel, choose **Add New → Project** and import this repository.
2. Set **Root Directory** to `backend`.
3. Use the detected Python/FastAPI settings and deploy.
4. In the backend project's **Settings → Environment Variables**, add:
   - `CORS_ORIGINS` = the frontend's exact origin, for example
     `https://ghostlink-web.vercel.app` (no path and no trailing slash).
5. Redeploy after setting the environment variable.

The backend URL should respond at `/api/health` and `/api/model/status`.

### 3. Deploy the frontend

1. Add another Vercel project using the same repository.
2. Set **Root Directory** to `frontend` and framework to **Vite**.
3. Set the **Production** environment variable:
   - `VITE_API_URL` = the backend URL followed by `/api`, for example
     `https://ghostlink-api.vercel.app/api`.
4. Deploy. If you change this value later, redeploy the frontend because Vite
   embeds `VITE_` variables at build time.
5. Copy the frontend's production origin into the backend's `CORS_ORIGINS` and
   redeploy the backend.

For Vercel Preview deployments, set Preview values for `VITE_API_URL` and
`CORS_ORIGINS` too, using the corresponding preview origins. Avoid `*` for
CORS in production.

### Vercel deployment limitations

- Vercel Functions accept request bodies up to 4.5 MB by default. Production
  image upload is therefore limited to 4 MB in the UI; local development keeps
  the 10 MB limit. Vercel documents a larger request-body beta for eligible
  plans and configurations.
- Scan history uses SQLite under the function's temporary directory on Vercel.
  That storage is not durable or shared between function instances. Use a
  hosted database before relying on persistent scan history.
- The QR model and native dependencies are bundled with the Python function.
  If deployment reports a function bundle-size limit, check the Vercel build
  output and exclude additional unused files; never exclude `models/`.
- Dataset scanning and model training are local operations. The Vercel
  deployment uses the checked-in trained model and does not retrain at startup.

See Vercel's guides for [Vite](https://vercel.com/docs/frameworks/frontend/vite),
[FastAPI](https://vercel.com/docs/frameworks/backend/fastapi), and
[monorepos](https://vercel.com/docs/monorepos).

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

The application decodes supplied QR images locally and trains its URL classifier from the folder labels. The default command scans every supported image recursively under all `benign` and `malicious` folders in `dataset/`, including the two larger folders and the 500-image folders:

```powershell
cd backend
python -m scripts.train_model --dataset-dir ..\dataset
python -m pytest
```

For a quick development run only, limit the number of images sampled per folder
(the sample is deterministic). Omit this option for full-dataset training:

```powershell
python -m scripts.train_model --dataset-dir ..\dataset --max-images-per-folder 5000
```

Training never visits decoded URLs. QR payloads that wrap a URL in a pandas Series display are normalized consistently during training and scanning. The loader reports corrupt images, undecodable QR codes, duplicate images and URLs, and caches image decode results in `backend/data/qr_dataset_cache.sqlite3`; changed files are decoded again. It compares Logistic Regression, Decision Tree, Random Forest and HistGradientBoosting, selects on validation data, and uses stratified domain-grouped train/validation/test splits to reduce leakage. Held-out metrics and the confusion matrix are written to `backend/reports/model_evaluation.json`; the active estimator is saved to `backend/models/url_model.joblib`, with metadata in `backend/models/model_metadata.json`. Training logs are saved to `backend/reports/training.log`. Dataset labels are inferred from folder names; provenance and licensing are not verified. Do not treat supplied-data metrics as a real-world accuracy guarantee.

## Privacy and safety

- Camera permission is requested only after the user starts camera scanning.
- Uploaded images are size-limited to 10 MB.
- No URL is opened automatically.
- High-risk destinations are blocked by default.
- History is optional and authentication-like URL parameters are redacted.
- Private, loopback, link-local, and reserved DNS results are blocked from external inspection.
- No third-party reputation key is required.
