# Fixture Git smart-HTTP server for e2e (anonymous; token auth is ignored).
# Build context: test/e2e  (docker build -f gitserver/Dockerfile .)
FROM alpine:3.20
RUN apk add --no-cache git git-daemon busybox-extras
COPY fixtures/repo /tmp/work
RUN git config --global user.email e2e@example.invalid \
 && git config --global user.name e2e \
 && git config --global init.defaultBranch main \
 && cd /tmp/work && git init -q && git add -A && git commit -q -m fixtures \
 && git clone -q --bare /tmp/work /srv/repo.git \
 && git -C /srv/repo.git config http.receivepack false \
 && git config --global --add safe.directory '*' \
 && rm -rf /tmp/work
COPY gitserver/git.cgi /www/cgi-bin/git.cgi
RUN chmod +x /www/cgi-bin/git.cgi
EXPOSE 8080
CMD ["httpd", "-f", "-vv", "-p", "8080", "-h", "/www"]
