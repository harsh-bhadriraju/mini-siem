FROM python:3.15-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
RUN pip install --no-cache-dir . && useradd --create-home app && mkdir /data && chown app /data /app
USER app
VOLUME /data
EXPOSE 8000
# The server refuses to start without MINISIEM_PASSWORD, because it listens beyond localhost here.
ENTRYPOINT ["minisiem", "--db", "/data/minisiem.db"]
CMD ["serve", "--host", "0.0.0.0"]
