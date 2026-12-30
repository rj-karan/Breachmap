FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ARG TOOL
COPY ${TOOL}.txt /requirements.txt
RUN pip install --require-hashes --no-cache-dir -r /requirements.txt
USER 65534:65534
