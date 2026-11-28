FROM openresty/openresty:alpine-fat
RUN opm get fffonion/lua-resty-openssl
COPY deps/lua-resty-jwt/lib/ /usr/local/openresty/site/lualib/
