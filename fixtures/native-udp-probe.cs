using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

internal static class UdpProbe
{
    public static int Main(string[] args)
    {
        bool control = args[0] == "control";
        if (!control)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(20);
            while (!File.Exists(args[0]))
            {
                if (DateTime.UtcNow >= deadline) throw new TimeoutException("SDK ready");
                Thread.Sleep(20);
            }
        }
        for (int round = 0; round < (control ? 1 : 2); round++)
        {
            using (var socket = new UdpClient(new IPEndPoint(IPAddress.Parse("192.168.56.1"), control ? 0 : 49263)))
            {
                socket.Client.ReceiveTimeout = 2500;
                socket.Connect("192.168.56.103", 29472);
                for (int index = 0; index < (control ? 1 : 4); index++)
                {
                    string value = control ? "*" : String.Format("native-{0}-{1}", round, index);
                    byte[] request = Encoding.ASCII.GetBytes(value);
                    socket.Send(request, request.Length);
                    IPEndPoint source = new IPEndPoint(IPAddress.Any, 0);
                    if (Encoding.ASCII.GetString(socket.Receive(ref source)) != value)
                        throw new InvalidDataException("Echo payload differs");
                    Console.WriteLine("echo={0} from={1}", value, source);
                }
            }
        }
        return 0;
    }
}
