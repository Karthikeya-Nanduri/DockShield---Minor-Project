# Implicit root - No USER instruction at all
FROM ubuntu:20.04

RUN apt-get update && apt-get install -y curl

ENV APP_NAME=myapp

EXPOSE 8080

CMD ["python3", "app.py"]
