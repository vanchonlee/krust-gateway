# gateway.krust.io

The project's homepage: one static page, no build step. Cloudflare Pages
serves this directory from `main` at <https://gateway.krust.io>.

- `index.html` is the page, with its CSS and script inline. It loads only
  its fonts from Google Fonts.
- `favicon.svg` is a copy of `docs/img/logo.svg`.

Open `index.html` in a browser to see a change.

The install commands name the current release. The release commit that
updates `README.md` updates them too:

```sh
grep -n '0\.6\.1' site/index.html
```

Facts on the page (features, conformance, benchmark numbers) come from
`README.md` and `docs/`; change them there first.
