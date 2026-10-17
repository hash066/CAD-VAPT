FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN mkdir -p /app/data/uploads

ENV DATABASE_PATH=/app/data/a3.db
ENV JWT_SECRET=dev-only-change-me
ENV A3_UPLOAD_ROOT=/app/data/uploads

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
