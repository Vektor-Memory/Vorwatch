FROM node:20.11 AS build
RUN npm ci
FROM node:20.11
ENV API_TOKEN_FILE=/run/secrets/t
USER node
