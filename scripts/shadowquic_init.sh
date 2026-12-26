#!/bin/sh /etc/rc.common

START=99
STOP=10
NAME=shadowquic
PROG=/usr/bin/shadowquic
CONF=/etc/shadowquic/config.yaml

start() {
    echo "Starting $NAME..."
    pidof $PROG | xargs -r kill -9
    sleep 1
    $PROG run -c $CONF >/dev/null 2>&1 &
    echo $! > /var/run/$NAME.pid
}

stop() {
    echo "Stopping $NAME..."
    pidof $PROG | xargs -r kill -9
    rm -f /var/run/$NAME.pid
}

restart() {
    stop
    sleep 1
    start
}
