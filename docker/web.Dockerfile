# syntax=docker/dockerfile:1
# HealCI front end: static single-page dashboard plus a reverse proxy for /api. The only service that is published to the host.
FROM nginxinc/nginx-unprivileged:1.30.6-alpine

COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY code/healci/dashboard/static/ /usr/share/nginx/html/static/
