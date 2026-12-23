# Runs lab/rough.sh and leaves one sealed file of a constant size, whatever came of it. Prints nothing useful.
set -u
out="$RUNNER_TEMP/out"
mkdir "$out" "$RUNNER_TEMP/sealed"
sudo env PART="$PART" timeout -k 20 2700 sh lab/rough.sh "$out" > "$out/output.txt" 2>&1
echo "exit $?" >> "$out/output.txt"
sudo chown -R "$(id -u)" "$out"
tar -C "$RUNNER_TEMP" -czf "$RUNNER_TEMP/plain" out
size=$(stat -c %s "$RUNNER_TEMP/plain")
if [ "$size" -gt 8388608 ]; then echo "too large: $size" > "$RUNNER_TEMP/plain"; fi
truncate -s 8M "$RUNNER_TEMP/plain"
openssl cms -encrypt -binary -aes-256-cbc -outform DER -in "$RUNNER_TEMP/plain" \
  -out "$RUNNER_TEMP/sealed/part" lab/results.crt
sealed=$?
sudo rm -rf "$out" "$RUNNER_TEMP/plain" "$RUNNER_TEMP/programs"
exit $sealed
