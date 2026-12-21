# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

%global debug_package %{nil}
%undefine _debuginfo_subpackages
%undefine _debugsource_packages
%global rust_version 1.100.1

Name:           weneed-core
Version:        0.1.0
Release:        1%{?dist}
Summary:        Weneed Core
License:        BSD-3-Clause
URL:            https://github.com/autorepobot/weneed-core
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  ca-certificates
BuildRequires:  clang
BuildRequires:  clang-devel
BuildRequires:  cmake
BuildRequires:  curl
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  gzip
BuildRequires:  libatomic
BuildRequires:  llvm-devel
BuildRequires:  make
BuildRequires:  ninja-build
BuildRequires:  perl
BuildRequires:  pkgconf-pkg-config
BuildRequires:  python3
BuildRequires:  tar
BuildRequires:  xz

%description
Weneed Core is a Rust-based networking core.

%prep
%autosetup -p1

curl --proto '=https' --tlsv1.2 -sSf \
    https://sh.rustup.rs -o rustup-init.sh

sh rustup-init.sh \
    -y --profile minimal \
    --default-toolchain %{rust_version} \
    --no-modify-path

export PATH="$HOME/.cargo/bin:$PATH"

rustup component add clippy

cargo install --locked --version 0.73.2 bindgen-cli

bindgen --version

%build
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TERM_COLOR=never
export CARGO_BUILD_JOBS=3
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_TEST_DEBUG=0

test "$(rustc --version | awk '{print $2}')" = "%{rust_version}"

cargo clippy --locked \
    -p weneed-runtime --bin weneed-core \
    --features production -- -D warnings

cargo build --locked --release \
    -p weneed-runtime --bin weneed-core \
    --features production

target/release/weneed-core --version

%install
install -Dpm0755 target/release/weneed-core \
    %{buildroot}%{_bindir}/weneed-core

install -Dpm0644 LICENSE \
    %{buildroot}%{_licensedir}/%{name}/LICENSE

install -Dpm0644 THIRD_PARTY_LICENSES \
    %{buildroot}%{_licensedir}/%{name}/THIRD_PARTY_LICENSES

%check
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TERM_COLOR=never
export CARGO_BUILD_JOBS=3
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_TEST_DEBUG=0

cargo test --locked --workspace --lib --tests \
    --features weneed-runtime/production

%files
%license %{_licensedir}/%{name}/LICENSE
%license %{_licensedir}/%{name}/THIRD_PARTY_LICENSES
%{_bindir}/weneed-core

%changelog
* Mon Dec 21 2026 Build Bot <repobot@local> - 0.1.0-1
- Automated RHEL 10 Copr test build.
