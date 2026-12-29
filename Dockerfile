FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KRM_HOST=0.0.0.0 \
    PORT=8765

# Gerçek GCC (g++), Clang (clang++), Bubblewrap ve Python çalışma zamanı
RUN apt-get update && apt-get install -y --no-install-recommends \
      g++ \
      clang \
      bubblewrap \
      python3 \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Uygulama kodunu salt-okunur dizine yerleştir ve düşük yetkili kullanıcı oluştur
RUN useradd -m -u 10001 -s /usr/sbin/nologin krmrunner \
    && mkdir -p /opt/krm_cpp_ide

WORKDIR /opt/krm_cpp_ide
COPY server.py index.html krm_cpp.html /opt/krm_cpp_ide/
RUN chmod 555 /opt/krm_cpp_ide && chmod 444 /opt/krm_cpp_ide/*

USER krmrunner
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os,urllib.request; p=os.environ.get('PORT','8765'); urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=3)"

CMD ["python3", "/opt/krm_cpp_ide/server.py"]
