$ErrorActionPreference = "Stop"
[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime] | Out-Null

Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @"
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

public static class HyperVisionEngine {
    private static void LoadPixels(Bitmap bmp, out int w, out int h, out byte[] bgr, out byte[] gray) {
        w = bmp.Width; h = bmp.Height;
        var data = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
        int stride = data.Stride;
        byte[] raw = new byte[stride * h];
        Marshal.Copy(data.Scan0, raw, 0, raw.Length);
        bmp.UnlockBits(data);
        bgr = new byte[w * h * 3]; gray = new byte[w * h];
        for (int y = 0; y < h; y++) {
            int sRow = y * stride, dRow = y * w;
            for (int x = 0; x < w; x++) {
                int sp = sRow + x * 3, dp = (dRow + x) * 3;
                byte b = raw[sp], g = raw[sp + 1], r = raw[sp + 2];
                bgr[dp] = b; bgr[dp + 1] = g; bgr[dp + 2] = r;
                gray[dRow + x] = (byte)((r * 77 + g * 150 + b * 29) >> 8);
            }
        }
    }

    private static void BuildIntegral(byte[] gray, int w, int h, out long[] sum, out long[] sqSum) {
        int st = w + 1;
        sum = new long[st * (h + 1)]; sqSum = new long[st * (h + 1)];
        for (int y = 1; y <= h; y++) {
            long rS = 0, rSq = 0;
            int gOff = (y - 1) * w, iOff = y * st, pOff = (y - 1) * st;
            for (int x = 1; x <= w; x++) {
                long v = gray[gOff + x - 1]; rS += v; rSq += v * v;
                sum[iOff + x] = sum[pOff + x] + rS; sqSum[iOff + x] = sqSum[pOff + x] + rSq;
            }
        }
    }

    private static void QueryIntegral(long[] sum, long[] sq, int st, int x, int y, int w, int h, out double s, out double s2) {
        int r1 = y * st, r2 = (y + h) * st, x2 = x + w;
        s = sum[r2 + x2] - sum[r1 + x2] - sum[r2 + x] + sum[r1 + x];
        s2 = sq[r2 + x2] - sq[r1 + x2] - sq[r2 + x] + sq[r1 + x];
    }

    public static string MatchTemplate(string screenPath, string templatePath, double threshold, double[] scales) {
        using (var sBmp = new Bitmap(screenPath))
        using (var tOrig = new Bitmap(templatePath)) {
            int sw, sh; byte[] sBgr, sGray;
            LoadPixels(sBmp, out sw, out sh, out sBgr, out sGray);
            long[] iSum, iSq; BuildIntegral(sGray, sw, sh, out iSum, out iSq);
            int iStride = sw + 1;
            double bestScore = -1.0, bestScale = 1.0;
            int bestX = 0, bestY = 0, bestW = 0, bestH = 0;
            object gate = new object();

            foreach (double sc in scales) {
                int tw = Math.Max(4, (int)Math.Round(tOrig.Width * sc)), th = Math.Max(4, (int)Math.Round(tOrig.Height * sc));
                if (tw > sw || th > sh) continue;
                Bitmap tBmp = (Math.Abs(sc - 1.0) < 1e-3) ? tOrig : new Bitmap(tOrig, new Size(tw, th));
                try {
                    int dw, dh; byte[] tBgr, tGray;
                    LoadPixels(tBmp, out dw, out dh, out tBgr, out tGray);
                    int n = tw * th; double tSum = 0;
                    for (int i = 0; i < n; i++) tSum += tGray[i];
                    double tMean = tSum / n, tSqDiff = 0;
                    for (int i = 0; i < n; i++) { double d = tGray[i] - tMean; tSqDiff += d * d; }
                    double tNorm = Math.Sqrt(tSqDiff);
                    bool isFlat = tNorm < Math.Sqrt(n) * 3.0;
                    int maxX = sw - tw, maxY = sh - th, stride = (tw >= 16 && th >= 16) ? 2 : 1;

                    Parallel.For(0, (maxY / stride) + 1, yi => {
                        int y = yi * stride, lx = 0, ly = 0; double localBest = -1.0;
                        for (int x = 0; x <= maxX; x += stride) {
                            double wS, wSq; QueryIntegral(iSum, iSq, iStride, x, y, tw, th, out wS, out wSq);
                            double wVar = Math.Max(0.0, wSq - (wS * wS) / n), score;
                            if (isFlat) {
                                if (wVar > n * 400.0) continue;
                                double l1 = 0; int samples = 0, step = Math.Max(1, Math.Min(tw, th) / 4);
                                for (int ty = 0; ty < th; ty += step) {
                                    int sR = ((y + ty) * sw + x) * 3, tR = (ty * tw) * 3;
                                    for (int tx = 0; tx < tw; tx += step) {
                                        int sp = sR + tx * 3, tp = tR + tx * 3;
                                        l1 += Math.Abs(sBgr[sp] - tBgr[tp]) + Math.Abs(sBgr[sp + 1] - tBgr[tp + 1]) + Math.Abs(sBgr[sp + 2] - tBgr[tp + 2]);
                                        samples++;
                                    }
                                }
                                score = 1.0 - (l1 / (samples * 765.0));
                            } else {
                                if (wVar < 1e-4) continue;
                                double dot = 0; int step = stride;
                                for (int ty = 0; ty < th; ty += step) {
                                    int sR = (y + ty) * sw + x, tR = ty * tw;
                                    for (int tx = 0; tx < tw; tx += step) dot += sGray[sR + tx] * (tGray[tR + tx] - tMean);
                                }
                                if (step == 2) dot *= 4.0;
                                score = dot / (Math.Sqrt(wVar) * tNorm);
                            }
                            if (score > localBest) { localBest = score; lx = x; ly = y; }
                        }
                        if (localBest > bestScore - 0.08) {
                            lock (gate) {
                                for (int ry = Math.Max(0, ly - stride); ry <= Math.Min(maxY, ly + stride); ry++)
                                    for (int rx = Math.Max(0, lx - stride); rx <= Math.Min(maxX, lx + stride); rx++) {
                                        double r = EvalExact(sBgr, sGray, sw, tBgr, tGray, tw, th, tMean, tNorm, isFlat, rx, ry);
                                        if (r > bestScore) { bestScore = r; bestX = rx; bestY = ry; bestW = tw; bestH = th; bestScale = sc; }
                                    }
                            }
                        }
                    });
                } finally { if (!ReferenceEquals(tBmp, tOrig)) tBmp.Dispose(); }
            }
            return string.Format(System.Globalization.CultureInfo.InvariantCulture,
                "{{\"found\":{0},\"score\":{1:F4},\"x\":{2},\"y\":{3},\"width\":{4},\"height\":{5},\"cx\":{6},\"cy\":{7},\"scale\":{8:F2}}}",
                bestScore >= threshold ? "true" : "false", bestScore, bestX, bestY, bestW, bestH, bestX + bestW / 2, bestY + bestH / 2, bestScale);
        }
    }

    private static double EvalExact(byte[] sBgr, byte[] sGray, int sw, byte[] tBgr, byte[] tGray, int tw, int th, double tMean, double tNorm, bool isFlat, int ox, int oy) {
        int n = tw * th;
        if (isFlat) {
            double l1 = 0;
            for (int y = 0; y < th; y++) {
                int sR = ((oy + y) * sw + ox) * 3, tR = (y * tw) * 3;
                for (int x = 0; x < tw; x++) { int sp = sR + x * 3, tp = tR + x * 3; l1 += Math.Abs(sBgr[sp] - tBgr[tp]) + Math.Abs(sBgr[sp + 1] - tBgr[tp + 1]) + Math.Abs(sBgr[sp + 2] - tBgr[tp + 2]); }
            }
            return 1.0 - (l1 / (n * 765.0));
        }
        double sSum = 0, sSq = 0, dot = 0;
        for (int y = 0; y < th; y++) {
            int sR = (oy + y) * sw + ox, tR = y * tw;
            for (int x = 0; x < tw; x++) { double sv = sGray[sR + x]; sSum += sv; sSq += sv * sv; dot += sv * (tGray[tR + x] - tMean); }
        }
        double sVar = sSq - (sSum * sSum) / n;
        if (sVar < 1e-6) return 0.0;
        double pen = 0; int cStep = Math.Max(1, Math.Min(tw, th) / 3), cnt = 0;
        for (int y = 0; y < th; y += cStep)
            for (int x = 0; x < tw; x += cStep) {
                int sp = ((oy + y) * sw + ox + x) * 3, tp = (y * tw + x) * 3;
                pen += (Math.Abs(sBgr[sp] - tBgr[tp]) + Math.Abs(sBgr[sp + 1] - tBgr[tp + 1]) + Math.Abs(sBgr[sp + 2] - tBgr[tp + 2])) / 765.0; cnt++;
            }
        return (dot / (Math.Sqrt(sVar) * tNorm)) * 0.85 + (1.0 - pen / Math.Max(1, cnt)) * 0.15;
    }

    public static string CropAndResize(string inPath, string outPath, int maxDim, int cx, int cy, int cw, int ch) {
        using (var raw = new Bitmap(inPath)) {
            int fw = raw.Width, fh = raw.Height, rx = 0, ry = 0, rw = fw, rh = fh;
            Bitmap src = raw;
            if (cw > 0 && ch > 0) {
                rx = Math.Min(fw - 1, Math.Max(0, cx)); ry = Math.Min(fh - 1, Math.Max(0, cy));
                rw = Math.Max(1, Math.Min(cw, fw - rx)); rh = Math.Max(1, Math.Min(ch, fh - ry));
                src = raw.Clone(new Rectangle(rx, ry, rw, rh), raw.PixelFormat);
            }
            try {
                int ow = src.Width, oh = src.Height;
                double sc = (ow > maxDim || oh > maxDim) ? Math.Min((double)maxDim / ow, (double)maxDim / oh) : 1.0;
                int nw = Math.Max(1, (int)Math.Round(ow * sc)), nh = Math.Max(1, (int)Math.Round(oh * sc));
                using (var dst = new Bitmap(src, new Size(nw, nh))) dst.Save(outPath, ImageFormat.Jpeg);
                return string.Format("{{\"origW\":{0},\"origH\":{1},\"sentW\":{2},\"sentH\":{3},\"rx\":{4},\"ry\":{5},\"fw\":{6},\"fh\":{7}}}", ow, oh, nw, nh, rx, ry, fw, fh);
            } finally { if (!ReferenceEquals(src, raw)) src.Dispose(); }
        }
    }
}
"@

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await-WinRT($WinRtTask, $ResultType) {
  $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
  $netTask.Wait(-1) | Out-Null
  return $netTask.Result
}

$script:OcrEngine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $script:OcrEngine) {
  foreach ($tag in @("zh-Hans-CN", "en-US")) {
    $script:OcrEngine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new($tag))
    if ($script:OcrEngine) { break }
  }
}

[Console]::Out.WriteLine('{"ready":true}')
[Console]::Out.Flush()

while (($line = [Console]::In.ReadLine()) -ne $null) {
  if (-not $line.Trim()) { continue }
  $reqId = ""
  try {
    $req = $line | ConvertFrom-Json; $reqId = $req.id; $op = $req.op
    if ($op -eq "match") {
      $json = [HyperVisionEngine]::MatchTemplate($req.screenPath, $req.templatePath, [double]$req.threshold, [double[]]@($req.scales))
      [Console]::Out.WriteLine("{`"id`":`"$reqId`",`"ok`":true,`"data`":$json}")
    } elseif ($op -eq "crop") {
      $json = [HyperVisionEngine]::CropAndResize($req.inPath, $req.outPath, [int]$req.maxDim, [int]$req.cx, [int]$req.cy, [int]$req.cw, [int]$req.ch)
      [Console]::Out.WriteLine("{`"id`":`"$reqId`",`"ok`":true,`"data`":$json}")
    } elseif ($op -eq "ocr") {
      if (-not $script:OcrEngine) { throw "No WinRT OCR language pack installed." }
      $file = Await-WinRT ([Windows.Storage.StorageFile]::GetFileFromPathAsync([System.IO.Path]::GetFullPath($req.imagePath))) ([Windows.Storage.StorageFile])
      $stream = Await-WinRT ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
      try {
        $dec = Await-WinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bmp = Await-WinRT ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        try { $ocr = Await-WinRT ($script:OcrEngine.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult]) } finally { $bmp.Dispose() }
      } finally { $stream.Dispose() }
      $terms = if ($req.query) { ($req.query -split '\|') | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 } } else { @() }
      $linesOut = @(); $matchesOut = @()
      foreach ($ln in $ocr.Lines) {
        $minX = 1e9; $minY = 1e9; $maxX = 0.0; $maxY = 0.0
        foreach ($w in $ln.Words) { $r = $w.BoundingRect; if ($r.X -lt $minX) { $minX = $r.X }; if ($r.Y -lt $minY) { $minY = $r.Y }; if ($r.X + $r.Width -gt $maxX) { $maxX = $r.X + $r.Width }; if ($r.Y + $r.Height -gt $maxY) { $maxY = $r.Y + $r.Height } }
        if ($minX -ge 1e8) { continue }
        $txt = ($ln.Text -replace '(?<=[\u4e00-\u9fff])\s+(?=[\u4e00-\u9fff])', '')
        $it = [ordered]@{ text = $txt; x = [int][Math]::Round($minX); y = [int][Math]::Round($minY); width = [int][Math]::Round($maxX - $minX); height = [int][Math]::Round($maxY - $minY); cx = [int][Math]::Round(($minX + $maxX) / 2.0); cy = [int][Math]::Round(($minY + $maxY) / 2.0) }
        $linesOut += $it
        foreach ($t in $terms) { if ($txt.IndexOf($t, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $matchesOut += $it; break } }
      }
      $resObj = [ordered]@{ lineCount = $linesOut.Count; matches = @($matchesOut); lines = @($linesOut | Select-Object -First 60) } | ConvertTo-Json -Depth 4 -Compress
      [Console]::Out.WriteLine("{`"id`":`"$reqId`",`"ok`":true,`"data`":$resObj}")
    } elseif ($op -eq "proxy") {
      $p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
      $val = if ($p -and $p.ProxyEnable -eq 1 -and $p.ProxyServer) { [string]$p.ProxyServer } else { "" }
      [Console]::Out.WriteLine("{`"id`":`"$reqId`",`"ok`":true,`"data`":$(@{ proxy = $val } | ConvertTo-Json -Compress)}")
    } else { throw "Unknown op: $op" }
  } catch {
    [Console]::Out.WriteLine("{`"id`":`"$reqId`",`"ok`":false,`"data`":$(@{ error = $_.Exception.Message } | ConvertTo-Json -Compress)}")
  }
  [Console]::Out.Flush()
}
