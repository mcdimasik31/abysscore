FROM node:24-bookworm-slim
WORKDIR /app
COPY --chmod=0644 package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --chown=node:node src ./src
COPY --chown=node:node db ./db
COPY --chown=node:node admin-web ./admin-web
USER node
# Verify runtime permissions before the image can be deployed.
RUN node --input-type=module -e "import {readFileSync} from 'node:fs'; JSON.parse(readFileSync('/app/package.json','utf8')); JSON.parse(readFileSync('/app/package-lock.json','utf8')); await import('fastify'); await import('pg'); await import('argon2');"
ARG ABYSSCORE_REVISION=unknown
LABEL org.opencontainers.image.revision=$ABYSSCORE_REVISION
ENV ABYSSCORE_IMAGE_REVISION=$ABYSSCORE_REVISION
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8080
EXPOSE 8080
CMD ["node","src/index.js"]
