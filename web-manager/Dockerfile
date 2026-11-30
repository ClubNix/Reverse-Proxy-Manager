FROM python:3
LABEL maintainer="Isnubi"

WORKDIR /app

COPY ./ /app

RUN pip install --no-cache-dir -r requirements.txt

EXPOSE 5000

CMD ["gunicorn", "-c", "gunicorn.conf.py", "--preload", "-w", "4", "-b", "0.0.0.0:5000", "app:app"]

