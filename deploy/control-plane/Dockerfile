FROM python:3.12-slim
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir '.[control]' && useradd --uid 10001 --create-home modelsign
USER 10001:10001
EXPOSE 8787
ENTRYPOINT ["modelsign", "control", "serve"]
CMD ["--db", "/data/control.db", "--host", "0.0.0.0", "--behind-tls-proxy"]
