FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUTF8=1 \
    PYTHONUNBUFFERED=1 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1 \
    HOME=/tmp

COPY requirements.txt /opt/financial-agent/requirements.txt
RUN python -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: \
        -r /opt/financial-agent/requirements.txt \
    && python -m pip check \
    && python -B -c "import numpy, pandas, scipy, statsmodels.api, sklearn"

WORKDIR /work
USER 10001:10001
CMD ["python", "-B", "-X", "utf8", "solution.py"]
