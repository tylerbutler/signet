alias b := build
alias t := test
alias f := format
alias l := check
alias c := clean
alias pr := ci
alias lint := check

# List available development tasks.
default:
    @just --list

# Build the library for Erlang and JavaScript.
build:
    trellis run build --target all

# Run the test suite on Erlang and Node.js.
test:
    trellis run test --target all

# Format Gleam source and tests.
format:
    trellis run format

# Check formatting without changing files.
format-check:
    trellis run format --check

# Type-check both targets.
check:
    trellis run check --target all

# Generate local API documentation in build/dev/docs/signet_fluid.
docs:
    trellis run docs

# Validate without modifying source formatting.
ci: format-check check test
# Remove build artifacts
clean:
    rm -rf build
