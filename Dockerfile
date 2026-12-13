# Collector image: runs scans, evaluates agent reports and renders the report.
#   docker build -t infrawatch .
#   docker run --rm --network host -v "$PWD/data:/data" infrawatch scan 10.10.30.0/24 --rtsp -o /data/scan.json
# --network host is needed so the scanner sees the real LAN (and its ARP table).
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim
RUN useradd --system --uid 10001 --no-create-home infrawatch
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
USER infrawatch
WORKDIR /data
ENTRYPOINT ["infrawatch"]
CMD ["--help"]
