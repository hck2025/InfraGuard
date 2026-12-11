FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server libpam-pwquality rsyslog telnetd cron && rm -rf /var/lib/apt/lists/*
RUN printf '\nPermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 10\nPermitEmptyPasswords yes\nX11Forwarding yes\n' >> /etc/ssh/sshd_config && printf 'demo-backdoor:x:0:0:Demo:/root:/bin/bash\n' >> /etc/passwd && chmod 644 /etc/shadow && touch /etc/world-writable-demo && chmod 666 /etc/world-writable-demo && cp /usr/bin/true /usr/local/bin/unsafe-demo && chmod 4755 /usr/local/bin/unsafe-demo
CMD ["bash"]
