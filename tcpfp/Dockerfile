FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        python3-dev \
        iptables \
        libnetfilter-queue-dev \
        libnfnetlink-dev \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir --break-system-packages NetfilterQueue scapy

WORKDIR /app
COPY ja4t_mangler.py tcp_shape.py entrypoint.sh tcp_shape_entrypoint.sh ./
RUN chmod +x entrypoint.sh tcp_shape_entrypoint.sh

ENTRYPOINT ["./entrypoint.sh"]
