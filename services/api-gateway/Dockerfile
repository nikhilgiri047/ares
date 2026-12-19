FROM kong:3.4-alpine

COPY kong.yml /usr/local/kong/declarative/
COPY plugins /usr/local/kong/plugins/

ENV KONG_DATABASE=off
ENV KONG_DECLARATIVE_CONFIG=/usr/local/kong/declarative/kong.yml
