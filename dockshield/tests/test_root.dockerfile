# Root Dockerfile - Should trigger ROOT_USER findings
FROM ubuntu:20.04

RUN apt-get update && apt-get install -y curl

ENV APP_NAME=myapp
ENV APP_PORT=8080

USER root

EXPOSE 8080

CMD ["python3", "app.py"]
