using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

internal static class RestartProbe
{
    public static int Main(string[] args)
    {
        int count = args.Length == 3 ? int.Parse(args[1]) : 120;
        int interval = args.Length == 3 ? int.Parse(args[2]) : 100;
        DateTime deadline = DateTime.UtcNow.AddSeconds(18);
        while (!File.Exists(args[0]))
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("SDK readiness");
            Thread.Sleep(10);
        }
        using (var udp = new UdpClient(new IPEndPoint(IPAddress.Parse("192.168.56.1"), 0)))
        {
            udp.Connect("192.168.56.103", 29472);
            udp.Client.Blocking = false;
            var from = new IPEndPoint(IPAddress.Any, 0);
            var clock = Stopwatch.StartNew();
            Console.WriteLine("application_local={0}", udp.Client.LocalEndPoint);
            for (int seq = 1; seq <= count; seq++)
            {
                while (clock.ElapsedMilliseconds < (seq - 1) * interval) Thread.Sleep(1);
                double sent = clock.Elapsed.TotalMilliseconds;
                try
                {
                    udp.Send(BitConverter.GetBytes(IPAddress.HostToNetworkOrder(seq)), 4);
                    Console.WriteLine("send seq={0} at_ms={1}", seq, sent.ToString("F3", CultureInfo.InvariantCulture));
                    while (clock.Elapsed.TotalMilliseconds - sent < interval - 2)
                    {
                        int remaining = Math.Max(1, (int)(interval - 2 - (clock.Elapsed.TotalMilliseconds - sent)));
                        if (!udp.Client.Poll(remaining * 1000, SelectMode.SelectRead)) break;
                        byte[] reply = udp.Receive(ref from);
                        if (reply.Length != 4) continue;
                        int received = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(reply, 0));
                        Console.WriteLine("recv seq={0} at_ms={1}", received,
                            clock.Elapsed.TotalMilliseconds.ToString("F3", CultureInfo.InvariantCulture));
                        if (received == seq) break;
                    }
                }
                catch (SocketException error)
                {
                    Console.WriteLine("socket_error seq={0} code={1}", seq, error.NativeErrorCode);
                }
            }
            while (udp.Client.Poll(100000, SelectMode.SelectRead))
            {
                byte[] reply = udp.Receive(ref from);
                if (reply.Length == 4)
                    Console.WriteLine("recv seq={0} at_ms={1}",
                        IPAddress.NetworkToHostOrder(BitConverter.ToInt32(reply, 0)),
                        clock.Elapsed.TotalMilliseconds.ToString("F3", CultureInfo.InvariantCulture));
            }
        }
        return 0;
    }
}
