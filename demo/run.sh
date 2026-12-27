#!/bin/bash
# Records the integrated Command Center demo with Egyptian-Arabic/English (franco) burnt-in subtitles.
# Needs the Command Center running (./purple.py console on 8400) with a FINISHED exercise in out/ (./purple.py new),
# plus Chromium, Node 22 and FFmpeg. Nothing is re-run: the page replays its own recorded events.
# FAST=1 only checks the replay (no video). Writes demo/demo.mp4 and demo/captions.srt.
set -e
cd "$(dirname "$0")/.."
URL=${URL:-http://127.0.0.1:8400}
curl -sf "$URL/api/stream" -m 1 >/dev/null 2>&1 || curl -sf "$URL/" >/dev/null 2>&1 || {
  echo "The Command Center is not answering on $URL."
  echo "Start it with:  ./purple.py console    (and run an exercise first: ./purple.py new)"; exit 1; }
out=$(mktemp -d); mkdir "$out/frames"
trap 'rm -rf "$out"' EXIT
node demo/story.mjs "$URL" "$out"
[ "$FAST" = 1 ] && exit 0
cp "$out/captions.srt" demo/captions.srt
ffmpeg -v error -y -f concat -i "$out/frames/list.txt" -vf "fps=15,scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:800:0:0:color=0x08070d,subtitles=demo/captions.srt:original_size=1280x800:force_style='FontName=Noto Sans,FontSize=7.2,MarginV=6,MarginL=12,MarginR=12,Outline=0,Shadow=0'" -t "$(cat "$out/seconds")" -c:v libx264 -crf 25 -preset veryfast -pix_fmt yuv420p -movflags +faststart demo/demo.mp4
ffprobe -v error -show_entries format=duration,size -of default=nw=1 demo/demo.mp4
echo "Done. Video: demo/demo.mp4 · franco subtitle script: demo/captions.srt"
