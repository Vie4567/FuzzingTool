# Chạy lab trong container. Build từ thư mục labs/:
#   docker build -t sentinel-lab -f deploy/Dockerfile .
#   docker run -p 8899:8899 -v "$PWD/access_log.jsonl:/app/access_log.jsonl" sentinel-lab
FROM python:3.12-slim
WORKDIR /app
COPY realistic_lab.py /app/
EXPOSE 8899
# --waf off: Cloudflare lam WAF o phia truoc.
ENTRYPOINT ["python", "realistic_lab.py", "--host", "0.0.0.0", "--port", "8899", "--waf", "off", "--access-log", "/app/access_log.jsonl"]
