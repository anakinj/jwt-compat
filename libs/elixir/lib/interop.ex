defmodule Interop do
  @algorithms ~w(HS256 RS256 PS256 ES256 ES384 ES512 EdDSA)

  def main([mode, work]) do
    input = read(Path.join(work, "input.json"))

    libraries = [
      %{
        name: "jose",
        app: :jose,
        algorithms: @algorithms,
        sign: &jose_sign(input, &1, &2),
        verify: &jose_verify(input, &1, &2),
        load_set: &jose_load/1,
        load_key: &jose_load/1,
        github: &jose_github/1
      },
      %{
        name: "joken",
        app: :joken,
        algorithms: @algorithms,
        sign: &joken_sign(input, &1, &2),
        verify: &joken_verify(input, &1, &2),
        github: &joken_github/1
      }
    ]

    entries = Enum.map(libraries, &run(&1, mode, work, input))
    directory = Path.join(work, Map.fetch!(%{"produce" => "produced", "verify" => "verified", "keys" => "loaded"}, mode))
    File.mkdir_p!(directory)
    File.write!(Path.join(directory, "elixir.json"), Jason.encode!(%{language: "elixir", libraries: entries}, pretty: true))
  end

  defp read(path), do: path |> File.read!() |> Jason.decode!()

  defp family(input, alg), do: input["key_for_algorithm"][alg]
  defp secret(input), do: input["keys"]["hmac"]["secret"]
  defp pem(input, alg, :sign), do: input["keys"][family(input, alg)]["private_pem"]
  defp pem(input, alg, :verify), do: input["keys"][family(input, alg)]["public_pem"]

  defp message(text), do: String.slice(text, 0, 200)

  defp attempt(fun) do
    fun.()
    %{ok: true}
  rescue
    error -> %{ok: false, error: message("#{inspect(error.__struct__)}: #{Exception.message(error)}")}
  catch
    kind, reason -> %{ok: false, error: message("#{kind}: #{inspect(reason)}")}
  end

  defp jose_key(input, alg, use) do
    case family(input, alg) do
      "hmac" -> JOSE.JWK.from_oct(secret(input))
      _ -> JOSE.JWK.from_pem(pem(input, alg, use))
    end
  end

  defp jose_sign(input, alg, payload) do
    {_, token} = JOSE.JWT.sign(jose_key(input, alg, :sign), %{"alg" => alg, "typ" => "JWT"}, payload) |> JOSE.JWS.compact()
    token
  end

  defp jose_check(result) do
    case result do
      {true, _, _} -> :ok
      other -> raise "Verification failed: #{inspect(other, limit: 3)}"
    end
  end

  defp jose_verify(input, alg, token), do: jose_check(JOSE.JWT.verify_strict(jose_key(input, alg, :verify), [alg], token))

  defp jose_load(map) do
    case JOSE.JWK.from_map(map) do
      %JOSE.JWK{} = jwk -> jwk
      other -> raise "Could not load the key: #{inspect(other, limit: 3)}"
    end
  end

  defp jose_github(github), do: jose_check(JOSE.JWT.verify_strict(JOSE.JWK.from_map(github["jwk"]), ["RS256"], github["token"]))

  defp joken_signer(input, alg, use) do
    case family(input, alg) do
      "hmac" -> Joken.Signer.create(alg, secret(input))
      _ -> Joken.Signer.create(alg, %{"pem" => pem(input, alg, use)})
    end
  end

  defp joken_sign(input, alg, payload) do
    {:ok, token} = Joken.Signer.sign(payload, joken_signer(input, alg, :sign))
    token
  end

  defp joken_verify(input, alg, token) do
    case Joken.Signer.verify(token, joken_signer(input, alg, :verify)) do
      {:ok, _} -> :ok
      {:error, reason} -> raise "Verification failed: #{inspect(reason)}"
    end
  end

  defp joken_github(github) do
    signer = Joken.Signer.create("RS256", %{"pem" => github["public_pem"]})
    config = Joken.Config.default_claims(iss: github["issuer"], aud: github["audience"], skip: [:jti])

    case Joken.verify_and_validate(config, github["token"], signer) do
      {:ok, _} -> :ok
      {:error, reason} -> raise "Verification failed: #{inspect(reason)}"
    end
  end

  defp run(library, mode, work, input) do
    entry = %{name: library.name, version: to_string(Application.spec(library.app, :vsn))}
    supported = library.algorithms

    case mode do
      "produce" ->
        {tokens, errors} =
          input["algorithms"]
          |> Enum.filter(&(&1 in supported))
          |> Enum.reduce({%{}, %{}}, fn alg, {tokens, errors} ->
            try do
              {Map.put(tokens, alg, Enum.map(input["payloads"], &library.sign.(alg, &1))), errors}
            rescue
              error -> {tokens, Map.put(errors, alg, message(Exception.message(error)))}
            catch
              kind, reason -> {tokens, Map.put(errors, alg, message("#{kind}: #{inspect(reason)}"))}
            end
          end)

        Map.merge(entry, %{tokens: tokens, errors: errors, unsupported: Enum.reject(input["algorithms"], &(&1 in supported))})

      "verify" ->
        results =
          read(Path.join(work, "verify.json"))["tokens"]
          |> Map.new(fn item ->
            if item["alg"] in supported do
              {item["id"], attempt(fn -> library.verify.(item["alg"], item["token"]) end)}
            else
              {item["id"], %{ok: false, unsupported: true}}
            end
          end)

        Map.put(entry, :results, results)

      "keys" ->
        github = read(Path.join(work, "github-token.json"))

        github_result =
          if github["error"], do: %{ok: false, error: github["error"]}, else: attempt(fn -> library.github.(github) end)

        entry = Map.put(entry, :github, github_result)

        if Map.has_key?(library, :load_key) do
          sets =
            read(Path.join(work, "keysets.json"))["providers"]
            |> Map.new(fn provider ->
              keys = Enum.map(provider["jwks"]["keys"], fn key -> attempt(fn -> library.load_key.(key) end) end)
              {provider["provider"], Map.put(attempt(fn -> library.load_set.(provider["jwks"]) end), :keys, keys)}
            end)

          Map.put(entry, :jwks, sets)
        else
          Map.put(entry, :jwks_unsupported, true)
        end
    end
  end
end
