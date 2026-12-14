FROM python:3.11-slim
RUN pip install --no-cache-dir fastapi==0.115.* uvicorn==0.32.* httpx==0.27.*
WORKDIR /app
COPY app.py .
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
