# Static site served by nginx. Run on host port 5500, which is an
# Authorized JavaScript origin of the Google OAuth client.
#   docker build -t gmail-transactions .
#   docker run -d --name gmail-transactions -p 5500:80 --restart unless-stopped gmail-transactions
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html app.js config.js styles.css /usr/share/nginx/html/
