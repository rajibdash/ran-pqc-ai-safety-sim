FROM python:3.11-slim AS build
WORKDIR /build
COPY . .
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.11-slim
LABEL org.opencontainers.image.title="ran-pqc-ai-safety-sim" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels ran-pqc-ai-safety-sim \
    && rm -rf /wheels \
    && useradd --uid 1000 --create-home sim \
    && install -d -o sim -g sim /app/artifacts
WORKDIR /app
USER sim
EXPOSE 9464
ENTRYPOINT ["ran-pqc-sim"]
CMD ["--slots", "200", "--inject-adversarial"]
