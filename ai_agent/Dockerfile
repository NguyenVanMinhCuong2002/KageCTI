FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY agent ./agent
RUN useradd --system --uid 10002 agent
USER agent
CMD ["celery", "-A", "agent.main", "worker", "-Q", "ai", "-c", "2", "--loglevel=INFO"]
