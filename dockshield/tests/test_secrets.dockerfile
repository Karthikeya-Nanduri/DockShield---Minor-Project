# Secrets Dockerfile - Should trigger HARDCODED_SECRET findings
FROM ubuntu:20.04

RUN apt-get update && apt-get install -y curl

ENV API_KEY=supersecret123
ENV DB_PASSWORD=mypassword456
ARG AWS_SECRET=awssecretkey789

RUN useradd -m appuser
USER appuser

EXPOSE 8080

CMD ["python3", "app.py"]
