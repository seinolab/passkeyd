%global debug_package %{nil}

# Let Cargo.toml control size optimization and symbol stripping.
%define use_cargo_release_flags \
if [ "${RUSTFLAGS+x}" ]; then \
    RUSTFLAGS=$(printf '%%s' "$RUSTFLAGS" | sed -E -e ':again' -e 's/(^|[[:space:]])-C[[:space:]]*(opt-level|strip)=[^[:space:]]+([[:space:]]|$)/ /g' -e 't again'); \
    export RUSTFLAGS; \
fi

Name:           passkeyd
Version:        0.2.1
Release:        1%{?dist}
Summary:        Passkey authentication gateway for web applications

License:        MIT OR Apache-2.0
URL:            https://github.com/seinolab/passkeyd
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  ca-certificates
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  pkgconf-pkg-config
BuildRequires:  openssl-devel
BuildRequires:  sqlite-devel >= 3.41.0
BuildRequires:  systemd-rpm-macros
BuildRequires:  systemd
%{?sysusers_requires_compat}
%{?systemd_requires}

%description
A WebAuthn gateway for applications that do not implement passkeys themselves.
It supports FastCGI authentication, session-based HTTP proxying, and protected
static files. Each instance runs behind a web server on a Unix socket.

%prep
%autosetup

# Keep the manual installation paths in the upstream files unchanged.
sed -i 's|/usr/local/bin/passkeyd|%{_bindir}/passkeyd|' passkeyd@.service
sed -i 's|/usr/local/share/passkeyd|%{_datadir}/passkeyd|g' examples/*.toml

%build
%use_cargo_release_flags
export CARGO_HOME="$PWD/.cargo-home"
# Requires network access to download dependencies pinned by Cargo.lock.
cargo build --release --locked --bin passkeyd

# Retain license notices from the downloaded crates in the binary RPM.
mkdir -p third-party-licenses
find .cargo-home/registry/src -type f \( -iname '*license*' -o -iname '*copying*' -o -iname '*notice*' \) \
    -exec cp --parents -t third-party-licenses {} +

%install
install -Dpm 0755 target/release/passkeyd %{buildroot}%{_bindir}/passkeyd
install -Dpm 0644 passkeyd@.service %{buildroot}%{_unitdir}/passkeyd@.service
install -Dpm 0644 passkeyd@.socket %{buildroot}%{_unitdir}/passkeyd@.socket
install -Dpm 0644 passkeyd.sysusers %{buildroot}%{_sysusersdir}/passkeyd.conf
install -d %{buildroot}%{_datadir}/passkeyd/htdocs
cp -a htdocs/. %{buildroot}%{_datadir}/passkeyd/htdocs/
install -d -m 0750 %{buildroot}%{_sysconfdir}/passkeyd

%check
%use_cargo_release_flags
export CARGO_HOME="$PWD/.cargo-home"
cargo test --release --locked

%pre
%sysusers_create_compat passkeyd.sysusers

%post
%systemd_post passkeyd@.service passkeyd@.socket

%preun
%systemd_preun passkeyd@.socket passkeyd@.service

%postun
%systemd_postun passkeyd@.service

%files
%doc README.md examples
%license third-party-licenses
%{_bindir}/passkeyd
%{_unitdir}/passkeyd@.service
%{_unitdir}/passkeyd@.socket
%{_sysusersdir}/passkeyd.conf
%{_datadir}/passkeyd/
%dir %attr(0750,root,passkeyd) %{_sysconfdir}/passkeyd

%changelog
* Thu Dec 24 2026 Takahiro Seino - 0.2.1-1
- Package the systemd socket unit and support on-demand startup with a configurable idle timeout
- Use Cargo's size optimization and symbol stripping settings in RPM builds
- Avoid restart requests for the uninstantiated systemd service template during upgrades

* Tue Dec 15 2026 Takahiro Seino - 0.2.0-2
- Download locked Cargo dependencies at build time instead of bundling sources

* Tue Dec 15 2026 Takahiro Seino - 0.2.0-1
- Initial package
