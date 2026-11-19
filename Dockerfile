FROM python:3.11-slim

WORKDIR /app

# Non-root user for security best practices
RUN groupadd -r aegis && useradd -r -g aegis aegis

COPY . /app

RUN chown -R aegis:aegis /app
USER aegis

EXPOSE 2222 9090

# Default to running the high-concurrency async tarpit engine
CMD ["python", "aegis_async.py", "--port", "2222", "--delay", "6.0"]
