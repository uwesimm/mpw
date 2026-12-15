# mpw

Command-line and HTTP password generator implementing the [Master Password
algorithm](https://en.wikipedia.org/wiki/Master_Password_(algorithm)).

The full documentation — CLI options, the HTTP/HTTPS API, password templates,
security considerations, and the algorithm notes — lives in the repository
README: [../README.md](../README.md).

## Quick start

```bash
cargo install --path .

# Generate a password (prompts for user, master password and site)
mpw -t x -k a -c 1

# Or start the local HTTP server on 127.0.0.1:8080
mpw --serve
```

`masterpassword-rs` (the algorithm crate) lives in `../masterpassword-rs`.

## License

MIT
