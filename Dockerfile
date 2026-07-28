# Универсальный образ — подходит для Fly.io, Railway, Cloud Run, VPS.
# Ключи задаются переменными окружения при запуске, не на этапе сборки:
# они не должны попадать в слои образа.
FROM node:20-alpine

WORKDIR /app

# Сначала манифесты — слой с зависимостями кэшируется отдельно.
COPY package*.json ./
RUN npm install --omit=dev

COPY . .

ENV PORT=3000
EXPOSE 3000

# Не запускаем от root.
USER node

CMD ["node", "server.js"]
