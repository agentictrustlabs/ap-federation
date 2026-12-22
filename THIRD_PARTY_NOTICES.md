# Third-party notices

The project [MIT License](LICENSE) covers original software the contributors have authority
to license. Preserve existing file notices. Dependencies, data, artwork, fonts, specifications,
service access and third-party marks have their own terms. The list below highlights components
requiring particular care. Inspect the exact output and retain the relevant license texts, source
and modification notices with each distribution.

## Visualizations and data

The scene renderer traces to `pokernight` via the Town scene implementation. Keep the source
credits with ports. Check the upstream renderer, imported artwork and changes independently.
Registry records, personal attestations, inference services and external content require their
own permissions. A public endpoint grants no authority to use another operator's account.

The [Door verifier notice](apps/door/verifier/THIRD_PARTY_NOTICES.md) accompanies the OpenAC
implementation in the container. Its verifying parameters are separately supplied inputs.

## yaml 2.8.1 · ISC

[Source](https://github.com/eemeli/yaml/tree/v2.8.1)

```text
Copyright Eemeli Aro <eemeli@gmail.com>

Permission to use, copy, modify, and/or distribute this software for any purpose
with or without fee is hereby granted, provided that the above copyright notice
and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THIS SOFTWARE.
```

## Delivered license appendix

The [license appendix](apps/site/assets/dependency-licenses.txt) includes the project license and
additional installed dependency notices. Serve it with the site. When the lock changes, install
the frozen dependencies and use the core repository's `scripts/release-inventory.mjs` from
this directory with a private output directory and `--write-notices`. Review the generated texts
and the outstanding items in `review.tsv` against the files actually included in the build.

## Cloudflare Containers

The [supplement for @cloudflare/containers 0.3.7](apps/site/assets/cloudflare/dependency-licenses.txt)
includes the [MIT notice at the release revision](https://github.com/cloudflare/containers/blob/298169f4aaba82e7b712458b7c6b14fc3e40ad78/LICENSE-MIT).
The Worker serves this text with the generated appendix at `/dependency-licenses.txt`.
Keep the supplement when rebuilding the inventory.
