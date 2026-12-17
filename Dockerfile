FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# sing-box (official release) for the local chain in screen_sg2.py
RUN curl -sL "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-linux-amd64.tar.gz" -o /tmp/sb.tar.gz \
    && tar -xzf /tmp/sb.tar.gz -C /tmp \
    && cp /tmp/sing-box-*/sing-box /app/sing-box && chmod +x /app/sing-box \
    && rm -rf /tmp/sb.tar.gz /tmp/sing-box-*
COPY app.py debug.py bind.py relaytest.py screen_direct.py screen.py rescreen2.py screen_sg2.py screen_multicountry.py /app/
RUN mkdir -p /app/out
CMD ["python3", "app.py"]
