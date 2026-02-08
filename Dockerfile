FROM rust:1.75-slim

WORKDIR /app

# Install dependencies
RUN apt-get update && apt-get install -y libssl-dev && rm -rf /var/lib/apt/lists/*

# Copy project files
COPY Cargo.toml Cargo.lock* ./
COPY src/ ./src/

# Build the project
RUN cargo build --release

# Copy database files (assumes they exist in db/ directory)
COPY db/os.db ./db/ 2>/dev/null || true
COPY db/users_*.db ./db/ 2>/dev/null || true

# Expose SSH port
EXPOSE 2222

# Default entrypoint with initialization
ENTRYPOINT ["./target/release/mayajal-core"]
CMD ["--os-db", "db/os.db", "--user-db", "db/users_alice.db", "--init"]
