FROM python:3.11-slim

RUN pip install --no-cache-dir flask==3.1.3

WORKDIR /app
COPY exclusions_panel.py /app/

EXPOSE 8791
ENV HOST=0.0.0.0 PORT=8791

CMD ["python", "/app/exclusions_panel.py"]
