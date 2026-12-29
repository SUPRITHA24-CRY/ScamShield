FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY backend/requirements.txt /app/backend/requirements.txt
RUN python -m pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend/app /app/backend/app
COPY ml/src /app/ml/src
COPY ml/artifacts/scamshield_model.joblib /app/ml/artifacts/scamshield_model.joblib
COPY ml/artifacts/scamshield_category_model.joblib /app/ml/artifacts/scamshield_category_model.joblib
COPY frontend/dist /app/frontend/dist

WORKDIR /app/backend
EXPOSE 8000

CMD ["sh", "-c", "python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
