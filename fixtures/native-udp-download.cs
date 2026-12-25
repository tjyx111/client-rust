using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;

internal static class UdpDownload
{
    const int Attempts = 6;

    public static int Main(string[] args)
    {
        bool large = args.Length == 4;
        int window = large ? int.Parse(args[2]) : 16;
        int rounds = large ? int.Parse(args[3]) : 3;
        if (window < 1 || window > 64 || rounds < 1 || rounds > 3)
            throw new ArgumentOutOfRangeException("window/rounds");
        if (args[0] != "direct")
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(22);
            while (!File.Exists(args[0]))
            {
                if (DateTime.UtcNow >= deadline) throw new TimeoutException("SDK ready");
                Thread.Sleep(20);
            }
        }
        using (var socket = new UdpClient(new IPEndPoint(IPAddress.Parse("192.168.56.1"), 0)))
        using (var sha = SHA256.Create())
        {
            socket.Client.ReceiveBufferSize = 256 * 1024;
            socket.Connect("192.168.56.103", 29472);
            for (int round = 0; round < rounds; round++)
                Download(socket, sha, round, args[1], large, window);
        }
        return 0;
    }

    static void Download(UdpClient socket, SHA256 sha, int round, string prefix, bool large, int window)
    {
        int chunk = large ? 1000 : 1024;
        int chunks = large ? 200000 : 1024;
        string expected = large ?
            "12ec654d1ae75c02873fd7449bc31d5a82c8771de5f95c8746d624842b26fe86" :
            "aa8c65e38c735f2f640bd7cc09df6da868ea664c5492e4c9127995ce3896d03a";
        var received = new bool[chunks];
        var content = new byte[chunk * chunks];
        var request = new byte[8];
        Buffer.BlockCopy(BitConverter.GetBytes(round), 0, request, 0, 4);
        var source = new IPEndPoint(IPAddress.Any, 0);
        int retry = 0, duplicate = 0, invalid = 0;
        string path = prefix + "-" + (round + 1) + ".bin";
        var timer = Stopwatch.StartNew();
        double previous = 0;
        int completed = 0, previousCompleted = 0;
        for (int start = 0; start < chunks; start += window)
        {
            int end = Math.Min(start + window, chunks);
            int missing = end - start;
            for (int attempt = 0; missing > 0 && attempt < Attempts; attempt++)
            {
                for (int index = start; index < end; index++)
                {
                    if (received[index]) continue;
                    Buffer.BlockCopy(BitConverter.GetBytes(index), 0, request, 4, 4);
                    socket.Send(request, request.Length);
                    if (attempt != 0) retry++;
                }
                var wait = Stopwatch.StartNew();
                while (missing > 0 && wait.ElapsedMilliseconds < 150)
                {
                    int remaining = Math.Max(1, 150 - (int)wait.ElapsedMilliseconds);
                    if (!socket.Client.Poll(remaining * 1000, SelectMode.SelectRead)) break;
                    byte[] packet = socket.Receive(ref source);
                    if (packet.Length != chunk + 16 || BitConverter.ToInt32(packet, 0) != round)
                    {
                        invalid++;
                        continue;
                    }
                    int index = BitConverter.ToInt32(packet, 4);
                    if (index >= 0 && index < chunks && received[index])
                    {
                        duplicate++;
                        continue;
                    }
                    if (index < start || index >= end)
                    {
                        invalid++;
                        continue;
                    }
                    byte[] digest = sha.ComputeHash(packet, 16, chunk);
                    bool valid = true;
                    for (int offset = 0; offset < 8; offset++)
                        valid &= packet[offset + 8] == digest[offset];
                    if (!valid)
                    {
                        invalid++;
                        continue;
                    }
                    Buffer.BlockCopy(packet, 16, content, index * chunk, chunk);
                    received[index] = true;
                    missing--;
                }
            }
            if (missing != 0) throw new TimeoutException("Window " + start + " still missing " + missing);
            completed = end;
            if (large && (completed - previousCompleted >= 25000 || completed == chunks))
            {
                double now = timer.Elapsed.TotalSeconds;
                int bytes = (completed - previousCompleted) * chunk;
                Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "segment_round={0} bytes={1} end_bytes={2} seconds={3:F6} mbps={4:F3}",
                    round + 1, bytes, completed * chunk, now - previous, bytes * 8 / (now - previous) / 1e6));
                previous = now;
                previousCompleted = completed;
            }
        }
        double network = timer.Elapsed.TotalSeconds;
        using (var file = new FileStream(path, FileMode.CreateNew))
        {
            file.Write(content, 0, content.Length);
            file.Flush(true);
        }
        double saved = timer.Elapsed.TotalSeconds;
        string hash;
        using (var file = File.OpenRead(path))
            hash = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "").ToLowerInvariant();
        if (hash != expected) throw new InvalidDataException("SHA-256 " + hash);
        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
            "download_round={0} bytes={1} network_s={2:F6} saved_s={3:F6} mbps={4:F3} requests={5} retransmits={6} duplicates={7} invalid={8} sha256={9}",
            round + 1, content.Length, network, saved, content.Length * 8 / saved / 1e6,
            chunks + retry, retry, duplicate, invalid, hash));
    }
}
