FROM python:3.11-slim
WORKDIR /app
COPY target_app/requirements.txt ./target_app/requirements.txt
RUN pip install --no-cache-dir -r target_app/requirements.txt
COPY target_app ./target_app
EXPOSE 8000
CMD ["uvicorn", "target_app.main:app", "--host", "0.0.0.0", "--port", "8000"]
