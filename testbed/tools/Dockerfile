FROM python:3.11-slim
RUN pip install --no-cache-dir httpx==0.27.*
WORKDIR /app
COPY loadgen.py .
ENTRYPOINT ["python", "loadgen.py"]
