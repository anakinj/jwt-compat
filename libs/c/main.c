#include <jansson.h>
#include <jwt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char *SUPPORTED[] = {"HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA",
				  "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", NULL};

static json_t *input;
static char error_buffer[256];

static int supported(const char *alg)
{
	for (int i = 0; SUPPORTED[i]; i++)
		if (strcmp(SUPPORTED[i], alg) == 0)
			return 1;
	return 0;
}

static json_t *read_json(const char *work, const char *name)
{
	char path[4096];
	json_error_t error;
	snprintf(path, sizeof(path), "%s/%s", work, name);
	json_t *value = json_load_file(path, 0, &error);
	if (!value) {
		fprintf(stderr, "Could not read %s: %s\n", path, error.text);
		exit(1);
	}
	return value;
}

static json_t *result(const char *error)
{
	if (!error)
		return json_pack("{s:b}", "ok", 1);
	return json_pack("{s:b,s:s%}", "ok", 0, "error", error, strnlen(error, 200));
}

static char *base64url(const unsigned char *data, size_t length)
{
	static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	char *out = malloc(length * 4 / 3 + 4);
	size_t o = 0;
	for (size_t i = 0; i < length; i += 3) {
		unsigned v = data[i] << 16;
		if (i + 1 < length) v |= data[i + 1] << 8;
		if (i + 2 < length) v |= data[i + 2];
		out[o++] = alphabet[(v >> 18) & 63];
		out[o++] = alphabet[(v >> 12) & 63];
		if (i + 1 < length) out[o++] = alphabet[(v >> 6) & 63];
		if (i + 2 < length) out[o++] = alphabet[v & 63];
	}
	out[o] = '\0';
	return out;
}

/* A one-key set made from the input's JWK for alg, or an oct JWK for HMAC. */
static jwk_set_t *key_set(const char *alg, int signing)
{
	const char *family = json_string_value(json_object_get(json_object_get(input, "key_for_algorithm"), alg));
	json_t *entry = json_object_get(json_object_get(input, "keys"), family);
	json_t *jwk;
	if (strcmp(family, "hmac") == 0) {
		const char *secret = json_string_value(json_object_get(entry, "secret"));
		char *k = base64url((const unsigned char *)secret, strlen(secret));
		jwk = json_pack("{s:s,s:s}", "kty", "oct", "k", k);
		free(k);
	} else {
		jwk = json_deep_copy(json_object_get(entry, signing ? "private_jwk" : "public_jwk"));
		if (!json_object_get(jwk, "alg"))
			json_object_set_new(jwk, "alg", json_string(alg));
	}
	json_t *set = json_pack("{s:[o]}", "keys", jwk);
	char *text = json_dumps(set, JSON_COMPACT);
	jwk_set_t *keys = jwks_create(text);
	free(text);
	json_decref(set);
	return keys;
}

static const char *sign(const char *alg, json_t *payload, char **token)
{
	jwk_set_t *keys = key_set(alg, 1);
	const jwk_item_t *item = jwks_item_get(keys, 0);
	jwt_builder_t *builder = jwt_builder_new();
	const char *error = NULL;
	if (jwks_error(keys) || !item || jwks_item_error(item)) {
		snprintf(error_buffer, sizeof(error_buffer), "Could not load the key: %s",
			 item ? jwks_item_error_msg(item) : jwks_error_msg(keys));
		error = error_buffer;
	} else if (jwt_builder_setkey(builder, jwt_str_alg(alg), item)) {
		snprintf(error_buffer, sizeof(error_buffer), "%s", jwt_builder_error_msg(builder));
		error = error_buffer;
	} else {
		const char *name;
		json_t *claim;
		json_object_foreach(payload, name, claim) {
			jwt_value_t value;
			if (json_is_integer(claim))
				jwt_set_SET_INT(&value, name, json_integer_value(claim));
			else
				jwt_set_SET_STR(&value, name, json_string_value(claim));
			jwt_builder_claim_set(builder, &value);
		}
		*token = jwt_builder_generate(builder);
		if (!*token) {
			snprintf(error_buffer, sizeof(error_buffer), "%s", jwt_builder_error_msg(builder));
			error = error_buffer;
		}
	}
	jwt_builder_free(builder);
	jwks_free(keys);
	return error;
}

static const char *check(jwt_checker_t *checker, const char *token)
{
	if (jwt_checker_verify(checker, token) == 0)
		return NULL;
	snprintf(error_buffer, sizeof(error_buffer), "%s", jwt_checker_error_msg(checker));
	return error_buffer;
}

static json_t *verify(const char *alg, const char *token)
{
	jwk_set_t *keys = key_set(alg, 0);
	const jwk_item_t *item = jwks_item_get(keys, 0);
	jwt_checker_t *checker = jwt_checker_new();
	const char *error;
	if (jwt_checker_setkey(checker, jwt_str_alg(alg), item)) {
		snprintf(error_buffer, sizeof(error_buffer), "%s", jwt_checker_error_msg(checker));
		error = error_buffer;
	} else {
		error = check(checker, token);
	}
	json_t *outcome = result(error);
	jwt_checker_free(checker);
	jwks_free(keys);
	return outcome;
}

static json_t *github(json_t *token)
{
	char *jwks = json_dumps(json_object_get(token, "jwks"), JSON_COMPACT);
	jwk_set_t *keys = jwks_create(jwks);
	free(jwks);
	jwk_item_t *item = jwks_find_bykid(keys, json_string_value(json_object_get(token, "kid")));
	jwt_checker_t *checker = jwt_checker_new();
	const char *error = NULL;
	if (!item) {
		error = "No key with the token's kid";
	} else if (jwt_checker_setkey(checker, JWT_ALG_RS256, item) ||
		   jwt_checker_claim_set(checker, JWT_CLAIM_ISS, json_string_value(json_object_get(token, "issuer"))) ||
		   jwt_checker_claim_set(checker, JWT_CLAIM_AUD, json_string_value(json_object_get(token, "audience")))) {
		snprintf(error_buffer, sizeof(error_buffer), "%s", jwt_checker_error_msg(checker));
		error = error_buffer;
	} else {
		error = check(checker, json_string_value(json_object_get(token, "token")));
	}
	json_t *outcome = result(error);
	jwt_checker_free(checker);
	jwks_free(keys);
	return outcome;
}

static json_t *load(json_t *jwks)
{
	char *text = json_dumps(jwks, JSON_COMPACT);
	jwk_set_t *keys = jwks_create(text);
	free(text);
	const char *error = NULL;
	if (!keys) {
		error = "jwks_create returned nothing";
	} else if (jwks_error(keys)) {
		snprintf(error_buffer, sizeof(error_buffer), "%s", jwks_error_msg(keys));
		error = error_buffer;
	}
	json_t *outcome = result(error);
	jwks_free(keys);
	return outcome;
}

static json_t *load_key(json_t *jwk)
{
	json_t *set = json_pack("{s:[O]}", "keys", jwk);
	char *text = json_dumps(set, JSON_COMPACT);
	json_decref(set);
	jwk_set_t *keys = jwks_create(text);
	free(text);
	const jwk_item_t *item = keys ? jwks_item_get(keys, 0) : NULL;
	const char *error = NULL;
	if (!item) {
		error = keys && jwks_error(keys) ? jwks_error_msg(keys) : "No key was loaded";
		snprintf(error_buffer, sizeof(error_buffer), "%s", error);
		error = error_buffer;
	} else if (jwks_item_error(item)) {
		snprintf(error_buffer, sizeof(error_buffer), "%s", jwks_item_error_msg(item));
		error = error_buffer;
	}
	json_t *outcome = result(error);
	jwks_free(keys);
	return outcome;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "Usage: jwt-interop <produce|verify|keys> <work>\n");
		return 1;
	}
	const char *mode = argv[1], *work = argv[2];
	input = read_json(work, "input.json");
	json_t *entry = json_pack("{s:s,s:s}", "name", "libjwt", "version", LIBJWT_VERSION);
	const char *directory;

	if (strcmp(mode, "produce") == 0) {
		json_t *tokens = json_object(), *errors = json_object(), *unsupported = json_array();
		size_t index;
		json_t *alg_value;
		json_array_foreach(json_object_get(input, "algorithms"), index, alg_value) {
			const char *alg = json_string_value(alg_value);
			if (!supported(alg)) {
				json_array_append(unsupported, alg_value);
				continue;
			}
			json_t *list = json_array();
			const char *error = NULL;
			size_t p;
			json_t *payload;
			json_array_foreach(json_object_get(input, "payloads"), p, payload) {
				char *token = NULL;
				error = sign(alg, payload, &token);
				if (error)
					break;
				json_array_append_new(list, json_string(token));
				free(token);
			}
			if (error) {
				json_object_set_new(errors, alg, json_stringn(error, strnlen(error, 200)));
				json_decref(list);
			} else {
				json_object_set_new(tokens, alg, list);
			}
		}
		json_object_set_new(entry, "tokens", tokens);
		json_object_set_new(entry, "errors", errors);
		json_object_set_new(entry, "unsupported", unsupported);
		directory = "produced";
	} else if (strcmp(mode, "verify") == 0) {
		json_t *verify_input = read_json(work, "verify.json"), *results = json_object();
		size_t index;
		json_t *item;
		json_array_foreach(json_object_get(verify_input, "tokens"), index, item) {
			const char *id = json_string_value(json_object_get(item, "id"));
			const char *alg = json_string_value(json_object_get(item, "alg"));
			if (!supported(alg))
				json_object_set_new(results, id, json_pack("{s:b,s:b}", "ok", 0, "unsupported", 1));
			else
				json_object_set_new(results, id, verify(alg, json_string_value(json_object_get(item, "token"))));
		}
		json_object_set_new(entry, "results", results);
		directory = "verified";
	} else if (strcmp(mode, "keys") == 0) {
		json_t *token = read_json(work, "github-token.json"), *keysets = read_json(work, "keysets.json");
		json_t *github_error = json_object_get(token, "error");
		json_object_set_new(entry, "github", github_error ? result(json_string_value(github_error)) : github(token));
		json_t *sets = json_object();
		size_t index;
		json_t *provider;
		json_array_foreach(json_object_get(keysets, "providers"), index, provider) {
			json_t *jwks = json_object_get(provider, "jwks"), *keys = json_array();
			size_t k;
			json_t *jwk;
			json_array_foreach(json_object_get(jwks, "keys"), k, jwk) json_array_append_new(keys, load_key(jwk));
			json_t *loaded = load(jwks);
			json_object_set_new(loaded, "keys", keys);
			json_object_set_new(sets, json_string_value(json_object_get(provider, "provider")), loaded);
		}
		json_object_set_new(entry, "jwks", sets);
		directory = "loaded";
	} else {
		fprintf(stderr, "Unknown mode %s\n", mode);
		return 1;
	}

	char path[4096];
	snprintf(path, sizeof(path), "%s/%s", work, directory);
	mkdir(path, 0755);
	snprintf(path, sizeof(path), "%s/%s/c.json", work, directory);
	json_t *output = json_pack("{s:s,s:[o]}", "language", "c", "libraries", entry);
	if (json_dump_file(output, path, JSON_INDENT(2))) {
		fprintf(stderr, "Could not write %s\n", path);
		return 1;
	}
	return 0;
}
