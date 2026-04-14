# 1. Must flag HIGH (.ssh)
COPY .ssh/ /root/.ssh/

# 2. Must flag HIGH (id_rsa)
COPY id_rsa /app/

# 3. Must flag HIGH (.env)
COPY .env /app/

# 4. Multiple matches: .env.ssh and id_rsa => Should only emit 1 finding!
COPY .env.ssh id_rsa /app/

# 5. Must NOT flag
COPY app.py /app/

# 6. Must NOT flag
COPY requirements.txt /app/

# Avoid irrelevant warnings
USER nonroot
FROM scratch
