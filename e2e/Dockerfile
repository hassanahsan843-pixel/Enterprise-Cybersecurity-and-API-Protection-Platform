# The dashboard in a real browser, against the running lab.
FROM mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
WORKDIR /e2e
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY playwright.config.ts tsconfig.json ./
COPY tests tests
RUN chown -R pwuser /e2e
USER pwuser
ENTRYPOINT ["npx", "playwright", "test"]
