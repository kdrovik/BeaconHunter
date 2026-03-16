using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using SharpPcap;
using PacketDotNet;

namespace BeaconHunter
{
    class Program
    {
        static Dictionary<string, List<DateTime>> connectionTimestamps = new Dictionary<string, List<DateTime>>();
        static double ENTROPY_THRESHOLD = 4.5;
        
        static void Main(string[] args)
        {
            Console.WriteLine("[*] BeaconHunter - C2 Hunter Module Initiated");
            
            var devices = CaptureDeviceList.Instance;
            if (devices.Count < 1)
            {
                Console.WriteLine("[-] No devices were found on this machine");
                return;
            }

            Console.WriteLine("\n[+] Available network devices:");
            for (int i = 0; i < devices.Count; i++)
            {
                Console.WriteLine($"{i}. {devices[i].Name} - {devices[i].Description}");
            }

            Console.Write("\n[*] Select a device index to commence capture (default 0): ");
            int deviceIndex = 0;
            string input = Console.ReadLine();
            if (!string.IsNullOrEmpty(input))
            {
                int.TryParse(input, out deviceIndex);
            }

            if (deviceIndex < 0 || deviceIndex >= devices.Count)
            {
                Console.WriteLine("[-] Invalid device index selected.");
                return;
            }

            var device = devices[deviceIndex];
            device.OnPacketArrival += new PacketArrivalEventHandler(Device_OnPacketArrival);

            int readTimeoutMilliseconds = 1000;
            device.Open(DeviceModes.Promiscuous, readTimeoutMilliseconds);

            Console.WriteLine($"\n[+] Actively listening on {device.Description}...");
            Console.WriteLine("[*] Press Ctrl+C to terminate the Hunter module.");
            
            try 
            {
                device.Capture();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[-] Capture error: {ex.Message}");
            }
        }

        private static void Device_OnPacketArrival(object sender, PacketCapture e)
        {
            var rawPacket = e.GetPacket();
            var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
            
            var tcpPacket = packet.Extract<TcpPacket>();
            var ipPacket = packet.Extract<IPPacket>();

            if (tcpPacket != null && ipPacket != null)
            {
                // Only inspect traffic going to common C2 ports (HTTP/HTTPS/Alt)
                if (tcpPacket.DestinationPort == 80 || tcpPacket.DestinationPort == 443 || tcpPacket.DestinationPort == 8080)
                {
                    string dstIp = ipPacket.DestinationAddress.ToString();
                    
                    // We only analyze packets with payload (to ignore pure SYN/ACK overhead)
                    if (tcpPacket.PayloadData != null && tcpPacket.PayloadData.Length > 0)
                    {
                        AnalyzePayload(tcpPacket, dstIp);
                    }

                    // For timing, we record connection starts (SYN packet) to measure true interval.
                    // Doing timing on only SYN prevents data bursts skewing the timing algorithms.
                    if (tcpPacket.Synchronize && !tcpPacket.Acknowledgment) 
                    {
                        AnalyzeTiming(dstIp, e.Header.Timeval.Date);
                    }
                }
            }
        }

        private static void AnalyzeTiming(string dstIp, DateTime timestamp)
        {
            if (!connectionTimestamps.ContainsKey(dstIp))
            {
                connectionTimestamps[dstIp] = new List<DateTime>();
            }

            connectionTimestamps[dstIp].Add(timestamp);

            var timestamps = connectionTimestamps[dstIp];
            if (timestamps.Count >= 3) // Need at least 3 samples to find statistical trends
            {
                var intervals = new List<double>();
                for (int i = 1; i < timestamps.Count; i++)
                {
                    intervals.Add((timestamps[i] - timestamps[i - 1]).TotalMilliseconds);
                }

                double avgInterval = intervals.Average();
                double variance = intervals.Sum(i => Math.Pow(i - avgInterval, 2)) / intervals.Count;
                double stdDev = Math.Sqrt(variance);

                // If standard deviation is within a reasonable bounds of the apparent base interval, it's jitter.
                // Assuming standard malware jitter is 10-30%, SD shouldn't wildly exceed 40% of the mean.
                if (stdDev > 0 && stdDev < (avgInterval * 0.40) && avgInterval > 1000) // Minimum 1s interval to prevent burst noise
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine($"\n[!] STATISTICAL ANOMALY: Possible C2 Beaconing Activity to {dstIp}");
                    Console.WriteLine($"      -> Median Connection Interval: {avgInterval:F0}ms");
                    Console.WriteLine($"      -> Standard Deviation (Jitter Profile): {stdDev:F0}ms");
                    Console.ResetColor();
                }
            }
            
            // Limit history to preserve memory and only track recent trends
            if (timestamps.Count > 10)
            {
                timestamps.RemoveAt(0);
            }
        }

        private static void AnalyzePayload(TcpPacket tcpPacket, string dstIp)
        {
            string payload = Encoding.ASCII.GetString(tcpPacket.PayloadData);
            
            // Look for basic HTTP structure (Assuming we're observing unencrypted traffic for the demo)
            if (payload.StartsWith("GET ") || payload.StartsWith("POST ") || payload.StartsWith("HTTP/"))
            {
                string[] lines = payload.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries);
                foreach (var line in lines)
                {
                    // Focus on historically abused headers for C2 data exfiltration
                    if (line.StartsWith("Cookie:", StringComparison.OrdinalIgnoreCase) || 
                        line.StartsWith("User-Agent:", StringComparison.OrdinalIgnoreCase))
                    {
                        var parts = line.Split(':', 2);
                        if (parts.Length == 2)
                        {
                            string headerValue = parts[1].Trim();
                            double entropy = CalculateShannonEntropy(headerValue);
                            
                            if (entropy > ENTROPY_THRESHOLD)
                            {
                                Console.ForegroundColor = ConsoleColor.Red;
                                Console.WriteLine($"\n[!] ENTROPY ANOMALY: High entropy/obfuscated data detected in {parts[0]} header communicating with {dstIp}");
                                Console.WriteLine($"      -> Calculated Shannon Entropy: {entropy:F2}");
                                Console.WriteLine($"      -> Suspicious Payload Component: {headerValue}");
                                Console.ResetColor();
                            }
                        }
                    }
                }
            }
        }

        public static double CalculateShannonEntropy(string s)
        {
            var map = new Dictionary<char, int>();
            foreach (char c in s)
            {
                if (!map.ContainsKey(c))
                    map.Add(c, 1);
                else
                    map[c]++;
            }

            double entropy = 0;
            int length = s.Length;
            foreach (var item in map)
            {
                double probability = (double)item.Value / length;
                entropy += probability * Math.Log(probability, 2);
            }
            return -entropy;
        }
    }
}
