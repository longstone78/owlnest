FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OWLNEST_HOME=/config OWLNEST_DB=/data/owlnest.db
RUN useradd --system --uid 10001 --home /app owlnest && mkdir -p /data /config && chown owlnest /data
WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/owlnest ./owlnest
USER owlnest
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/salute')" || exit 1
CMD ["uvicorn", "owlnest.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-access-log"]
