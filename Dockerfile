FROM python:3.12-slim

# iproute2 provides `tc`, which we use to add artificial network delay.
# libgmp-dev + gcc are needed to build gmpy2 (building block bignum=gmpy2).
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 libgmp-dev gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[fast]"

ENTRYPOINT ["python", "-m", "twoparty"]
