FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# install runtime deps
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# copy core package + backend
COPY pyproject.toml README.md /app/
COPY src /app/src
COPY backend/app /app/backend/app

# install core package (no deps, already installed)
RUN pip install --no-cache-dir --no-deps -e .

WORKDIR /app/backend
EXPOSE 8000
USER nobody
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
