# Safe Dockerfile - No issues expected
FROM ubuntu:20.04

RUN apt-get update && apt-get install -y curl

ENV APP_NAME=myapp
ENV APP_PORT=8080

RUN useradd -m appuser
USER appuser

EXPOSE 8080

CMD ["python3", "app.py"]
