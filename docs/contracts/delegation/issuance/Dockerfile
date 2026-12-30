FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl zstd python3 \
    && rm -rf /var/lib/apt/lists/*
COPY lean-toolchain lean-release.sha256 /tmp/
RUN version="$(cut -d: -f2 /tmp/lean-toolchain)" \
    && curl -fL --retry 3 "https://github.com/leanprover/lean4/releases/download/${version}/lean-${version#v}-linux.tar.zst" -o /tmp/lean.tar.zst \
    && sha256sum -c /tmp/lean-release.sha256 \
    && mkdir /opt/lean && tar --zstd -xf /tmp/lean.tar.zst --strip-components=1 -C /opt/lean \
    && rm /tmp/lean.tar.zst
ENV PATH="/opt/lean/bin:${PATH}"
RUN useradd --create-home --uid 10001 verifier
WORKDIR /work
COPY --chown=verifier:verifier . /work
USER verifier
CMD ["python3", "check.py"]
