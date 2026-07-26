FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
COPY configs ./configs
COPY scripts ./scripts

RUN pip install --no-cache-dir -e ".[defend]"

ENV OCTAGON_HOST=0.0.0.0
ENV OCTAGON_PORT=8787
EXPOSE 8787

CMD ["uvicorn", "octagon.api.main:app", "--host", "0.0.0.0", "--port", "8787"]
