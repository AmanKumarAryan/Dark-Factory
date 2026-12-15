FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /app
RUN mkdir -p /data
COPY src/ /app/src/

EXPOSE 8080
# main.py reads PORT and DATA_DIR from the environment; no shell is involved.
CMD ["python", "src/main.py"]
