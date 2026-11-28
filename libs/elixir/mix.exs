defmodule Interop.MixProject do
  use Mix.Project

  def project do
    [app: :interop, version: "0.1.0", elixir: "~> 1.14", deps: deps()]
  end

  def application do
    [extra_applications: [:crypto, :public_key]]
  end

  defp deps do
    [{:jose, ">= 1.11.0"}, {:joken, ">= 2.6.0"}, {:jason, ">= 1.4.0"}]
  end
end
