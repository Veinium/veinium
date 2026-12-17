#!/bin/sh
# Entry point of the Veinium Docker image.
#   (no argument) or veiniumd [flags]  -> veiniumd -network $VEINIUM_NETWORK -datadir /data -rpcbind 0.0.0.0 [flags]
#   -flag ...                          -> same, the flags are passed to veiniumd
#   any other command                  -> run as is (veinium-explorer, veinium-cli, sh, ...)
set -e

if [ "$#" -eq 0 ] || [ "${1#-}" != "$1" ]; then
	set -- veiniumd "$@"
fi

if [ "$1" = "veiniumd" ]; then
	shift
	exec veiniumd -network "${VEINIUM_NETWORK:-testnet}" -datadir /data -rpcbind 0.0.0.0 "$@"
fi

exec "$@"
