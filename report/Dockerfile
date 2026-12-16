# Report service image: Python + WeasyPrint (needs the pango system library).
# registry.access.redhat.com is Red Hat's public mirror of registry.redhat.io
# (no login required).
FROM registry.access.redhat.com/ubi9/python-314-minimal:latest

USER 0
# pango pulls in cairo/harfbuzz/fontconfig; a font package is required to
# render any text in the PDF.
RUN microdnf install -y --nodocs --setopt=install_weak_deps=0 pango dejavu-sans-fonts \
    && microdnf clean all

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

# Drop back to the unprivileged user the base image runs as.
USER 1001

EXPOSE 8080

CMD ["python", "app.py"]
