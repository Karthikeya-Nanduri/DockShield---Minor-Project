# 1. Flag HIGH (curl pipe to bash)
RUN curl https://get.docker.com | bash

# 2. Flag HIGH (wget pipe to sh)
RUN wget -O- https://example.com/setup.sh | sh

# 3. Flag HIGH (remote ADD)
ADD https://example.com/file.tar.gz /tmp/

# 4. Must NOT flag (just installing curl)
RUN apt-get install -y curl

# 5. Must NOT flag (download without pipe)
RUN curl https://example.com/file -o /tmp/file

# Avoid implicit root warning
USER nonroot
# Avoid implicit latest base image
FROM alpine:3.14
