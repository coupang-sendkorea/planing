FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY server.py app.js style.css index.html ./
EXPOSE 8765
CMD ["python", "server.py", "--no-browser"]
