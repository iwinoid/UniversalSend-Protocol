using System;
using System.Collections.Generic;
using System.Text;

namespace UniversalSend.Models.Protocol
{
    public sealed class QrCodeMatrix
    {
        private readonly bool[,] _modules;

        internal QrCodeMatrix(bool[,] modules)
        {
            _modules = modules;
        }

        public int Size
        {
            get { return _modules.GetLength(0); }
        }

        public bool IsDark(int x, int y)
        {
            return _modules[y, x];
        }
    }

    public static class QrCodeEncoder
    {
        private static readonly int[] TotalCodewords = { 0, 26, 44, 70, 100, 134, 172, 196, 242, 292 };
        private static readonly int[] DataCodewordsMedium = { 0, 16, 28, 44, 64, 86, 108, 124, 154, 182 };
        private static readonly int[] EcCodewordsPerBlockMedium = { 0, 10, 16, 26, 18, 24, 16, 18, 22, 22 };
        private static readonly int[] BlockCountMedium = { 0, 1, 1, 1, 2, 2, 4, 4, 4, 5 };
        private static readonly int[][] AlignmentCenters =
        {
            null,
            new int[0],
            new[] { 6, 18 },
            new[] { 6, 22 },
            new[] { 6, 26 },
            new[] { 6, 30 },
            new[] { 6, 34 },
            new[] { 6, 22, 38 },
            new[] { 6, 24, 42 },
            new[] { 6, 26, 46 },
        };
        private static readonly byte[] Exp = new byte[512];
        private static readonly byte[] Log = new byte[256];

        static QrCodeEncoder()
        {
            var value = 1;
            for (var i = 0; i < 255; i++)
            {
                Exp[i] = (byte)value;
                Log[value] = (byte)i;
                value <<= 1;
                if ((value & 0x100) != 0)
                    value ^= 0x11D;
            }
            for (var i = 255; i < 512; i++)
                Exp[i] = Exp[i - 255];
        }

        public static QrCodeMatrix EncodeText(string text)
        {
            return EncodeBytes(Encoding.UTF8.GetBytes(text ?? ""));
        }

        public static QrCodeMatrix EncodeBytes(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            var version = ChooseVersion(data.Length);
            var codewordBits = BuildCodewordBits(data, version);
            var size = 17 + 4 * version;
            var modules = new bool[size, size];
            var function = new bool[size, size];
            DrawFinder(modules, function, 3, 3);
            DrawFinder(modules, function, size - 4, 3);
            DrawFinder(modules, function, 3, size - 4);
            DrawTiming(modules, function);
            DrawAlignment(modules, function, version);
            if (version >= 7)
                DrawVersion(modules, function, version);
            DrawFormat(modules, function, 0, true);
            PlaceData(modules, function, codewordBits);
            bool[,] best = null;
            var bestScore = int.MaxValue;
            for (var mask = 0; mask < 8; mask++)
            {
                var candidate = (bool[,])modules.Clone();
                for (var y = 0; y < size; y++)
                {
                    for (var x = 0; x < size; x++)
                    {
                        if (!function[y, x] && MaskBit(mask, x, y))
                            candidate[y, x] = !candidate[y, x];
                    }
                }
                DrawFormat(candidate, function, mask, false);
                var score = Penalty(candidate);
                if (score < bestScore)
                {
                    bestScore = score;
                    best = candidate;
                }
            }
            return new QrCodeMatrix(best);
        }

        private static int ChooseVersion(int dataLength)
        {
            for (var version = 1; version <= 9; version++)
            {
                var capacityBits = DataCodewordsMedium[version] * 8;
                var requiredBits = 4 + 8 + dataLength * 8;
                if (requiredBits <= capacityBits)
                    return version;
            }
            throw new ArgumentException("Data is too long for the QR code encoder.", nameof(dataLength));
        }

        private static List<bool> BuildCodewordBits(byte[] data, int version)
        {
            var dataCapacity = DataCodewordsMedium[version];
            var capacityBits = dataCapacity * 8;
            var bits = new List<bool>(capacityBits);
            AppendBits(bits, 0x4, 4);
            AppendBits(bits, data.Length, 8);
            foreach (var value in data)
                AppendBits(bits, value, 8);
            var terminator = Math.Min(4, capacityBits - bits.Count);
            for (var i = 0; i < terminator; i++)
                bits.Add(false);
            while (bits.Count % 8 != 0)
                bits.Add(false);
            var dataBytes = new List<byte>(dataCapacity);
            for (var i = 0; i < bits.Count; i += 8)
            {
                var value = 0;
                for (var j = 0; j < 8; j++)
                    value = (value << 1) | (bits[i + j] ? 1 : 0);
                dataBytes.Add((byte)value);
            }
            var useSecondPad = false;
            while (dataBytes.Count < dataCapacity)
            {
                dataBytes.Add(useSecondPad ? (byte)0x11 : (byte)0xEC);
                useSecondPad = !useSecondPad;
            }

            var blockCount = BlockCountMedium[version];
            var ecLength = EcCodewordsPerBlockMedium[version];
            var shortLength = dataCapacity / blockCount;
            var extraBlocks = dataCapacity % blockCount;
            var dataBlocks = new byte[blockCount][];
            var ecBlocks = new byte[blockCount][];
            var offset = 0;
            for (var i = 0; i < blockCount; i++)
            {
                var length = shortLength + (i >= blockCount - extraBlocks ? 1 : 0);
                dataBlocks[i] = new byte[length];
                Array.Copy(dataBytes.ToArray(), offset, dataBlocks[i], 0, length);
                offset += length;
                ecBlocks[i] = ComputeRemainder(dataBlocks[i], ecLength);
            }

            var result = new List<bool>(TotalCodewords[version] * 8);
            var maxDataLength = shortLength + (extraBlocks > 0 ? 1 : 0);
            for (var i = 0; i < maxDataLength; i++)
            {
                for (var b = 0; b < blockCount; b++)
                {
                    if (i < dataBlocks[b].Length)
                        AppendBits(result, dataBlocks[b][i], 8);
                }
            }
            for (var i = 0; i < ecLength; i++)
            {
                for (var b = 0; b < blockCount; b++)
                    AppendBits(result, ecBlocks[b][i], 8);
            }
            return result;
        }

        private static byte[] ComputeRemainder(byte[] data, int ecLength)
        {
            var generator = new byte[] { 1 };
            for (var i = 0; i < ecLength; i++)
            {
                var next = new byte[generator.Length + 1];
                for (var j = 0; j < generator.Length; j++)
                {
                    next[j] ^= generator[j];
                    next[j + 1] ^= Multiply(generator[j], Exp[i]);
                }
                generator = next;
            }
            var work = new byte[data.Length + ecLength];
            Array.Copy(data, 0, work, 0, data.Length);
            for (var i = 0; i < data.Length; i++)
            {
                var factor = work[i];
                if (factor == 0)
                    continue;
                for (var j = 0; j < generator.Length; j++)
                    work[i + j] ^= Multiply(generator[j], factor);
            }
            var remainder = new byte[ecLength];
            Array.Copy(work, data.Length, remainder, 0, ecLength);
            return remainder;
        }

        private static byte Multiply(byte a, byte b)
        {
            if (a == 0 || b == 0)
                return 0;
            return Exp[Log[a] + Log[b]];
        }

        private static void AppendBits(List<bool> bits, int value, int count)
        {
            for (var i = count - 1; i >= 0; i--)
                bits.Add(((value >> i) & 1) != 0);
        }

        private static void DrawFinder(bool[,] modules, bool[,] function, int centerX, int centerY)
        {
            var size = modules.GetLength(0);
            for (var dy = -4; dy <= 4; dy++)
            {
                for (var dx = -4; dx <= 4; dx++)
                {
                    var x = centerX + dx;
                    var y = centerY + dy;
                    if (x < 0 || y < 0 || x >= size || y >= size)
                        continue;
                    var distance = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    modules[y, x] = distance != 2 && distance != 4;
                    function[y, x] = true;
                }
            }
        }

        private static void DrawTiming(bool[,] modules, bool[,] function)
        {
            var size = modules.GetLength(0);
            for (var i = 0; i < size; i++)
            {
                if (!function[6, i])
                {
                    modules[6, i] = i % 2 == 0;
                    function[6, i] = true;
                }
                if (!function[i, 6])
                {
                    modules[i, 6] = i % 2 == 0;
                    function[i, 6] = true;
                }
            }
        }

        private static void DrawAlignment(bool[,] modules, bool[,] function, int version)
        {
            var centers = AlignmentCenters[version];
            var last = centers.Length - 1;
            for (var i = 0; i < centers.Length; i++)
            {
                for (var j = 0; j < centers.Length; j++)
                {
                    if ((i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0))
                        continue;
                    var centerY = centers[i];
                    var centerX = centers[j];
                    for (var dy = -2; dy <= 2; dy++)
                    {
                        for (var dx = -2; dx <= 2; dx++)
                        {
                            var distance = Math.Max(Math.Abs(dx), Math.Abs(dy));
                            modules[centerY + dy, centerX + dx] = distance != 1;
                            function[centerY + dy, centerX + dx] = true;
                        }
                    }
                }
            }
        }

        private static void DrawVersion(bool[,] modules, bool[,] function, int version)
        {
            var remainder = version;
            for (var i = 0; i < 12; i++)
                remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25);
            var bits = (version << 12) | remainder;
            var size = modules.GetLength(0);
            for (var i = 0; i < 18; i++)
            {
                var bit = ((bits >> i) & 1) != 0;
                var a = size - 11 + i % 3;
                var b = i / 3;
                modules[b, a] = bit;
                function[b, a] = true;
                modules[a, b] = bit;
                function[a, b] = true;
            }
        }

        private static void DrawFormat(bool[,] modules, bool[,] function, int mask, bool reserveOnly)
        {
            var size = modules.GetLength(0);
            var data = mask;
            var remainder = data;
            for (var i = 0; i < 10; i++)
                remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
            var bits = ((data << 10) | remainder) ^ 0x5412;
            for (var i = 0; i <= 5; i++)
                SetFormatModule(modules, function, 8, i, reserveOnly, bits, i);
            SetFormatModule(modules, function, 8, 7, reserveOnly, bits, 6);
            SetFormatModule(modules, function, 8, 8, reserveOnly, bits, 7);
            SetFormatModule(modules, function, 7, 8, reserveOnly, bits, 8);
            for (var i = 9; i < 15; i++)
                SetFormatModule(modules, function, 14 - i, 8, reserveOnly, bits, i);
            for (var i = 0; i < 8; i++)
                SetFormatModule(modules, function, size - 1 - i, 8, reserveOnly, bits, i);
            for (var i = 8; i < 15; i++)
                SetFormatModule(modules, function, 8, size - 15 + i, reserveOnly, bits, i);
            modules[size - 8, 8] = true;
            function[size - 8, 8] = true;
        }

        private static void SetFormatModule(bool[,] modules, bool[,] function, int x, int y,
            bool reserveOnly, int bits, int index)
        {
            modules[y, x] = !reserveOnly && ((bits >> index) & 1) != 0;
            function[y, x] = true;
        }

        private static void PlaceData(bool[,] modules, bool[,] function, List<bool> bits)
        {
            var size = modules.GetLength(0);
            var bitIndex = 0;
            for (var right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6)
                    right = 5;
                var upward = ((right + 1) & 2) == 0;
                for (var vertical = 0; vertical < size; vertical++)
                {
                    var y = upward ? size - 1 - vertical : vertical;
                    for (var j = 0; j < 2; j++)
                    {
                        var x = right - j;
                        if (function[y, x])
                            continue;
                        modules[y, x] = bitIndex < bits.Count && bits[bitIndex];
                        bitIndex++;
                    }
                }
            }
        }

        private static bool MaskBit(int mask, int x, int y)
        {
            switch (mask)
            {
                case 0: return (x + y) % 2 == 0;
                case 1: return y % 2 == 0;
                case 2: return x % 3 == 0;
                case 3: return (x + y) % 3 == 0;
                case 4: return (y / 2 + x / 3) % 2 == 0;
                case 5: return (x * y) % 2 + (x * y) % 3 == 0;
                case 6: return ((x * y) % 2 + (x * y) % 3) % 2 == 0;
                default: return ((x + y) % 2 + (x * y) % 3) % 2 == 0;
            }
        }

        private static int Penalty(bool[,] modules)
        {
            var size = modules.GetLength(0);
            var score = 0;
            for (var y = 0; y < size; y++)
            {
                var run = 1;
                for (var x = 1; x < size; x++)
                {
                    if (modules[y, x] == modules[y, x - 1])
                    {
                        run++;
                    }
                    else
                    {
                        if (run >= 5)
                            score += 3 + (run - 5);
                        run = 1;
                    }
                }
                if (run >= 5)
                    score += 3 + (run - 5);
            }
            for (var x = 0; x < size; x++)
            {
                var run = 1;
                for (var y = 1; y < size; y++)
                {
                    if (modules[y, x] == modules[y - 1, x])
                    {
                        run++;
                    }
                    else
                    {
                        if (run >= 5)
                            score += 3 + (run - 5);
                        run = 1;
                    }
                }
                if (run >= 5)
                    score += 3 + (run - 5);
            }
            for (var y = 0; y < size - 1; y++)
            {
                for (var x = 0; x < size - 1; x++)
                {
                    var value = modules[y, x];
                    if (value == modules[y, x + 1] && value == modules[y + 1, x] && value == modules[y + 1, x + 1])
                        score += 3;
                }
            }
            score += FindPatternPenalty(modules, true);
            score += FindPatternPenalty(modules, false);
            var dark = 0;
            for (var y = 0; y < size; y++)
            {
                for (var x = 0; x < size; x++)
                {
                    if (modules[y, x])
                        dark++;
                }
            }
            var total = size * size;
            score += Math.Abs(dark * 20 - total * 10) / total * 10;
            return score;
        }

        private static int FindPatternPenalty(bool[,] modules, bool rows)
        {
            var size = modules.GetLength(0);
            var score = 0;
            for (var outer = 0; outer < size; outer++)
            {
                for (var start = 0; start + 6 < size; start++)
                {
                    if (!IsFinderLike(modules, rows, outer, start))
                        continue;
                    var before = start >= 4;
                    for (var i = 1; i <= 4 && before; i++)
                        before = !GetModule(modules, rows, outer, start - i);
                    var after = start + 10 < size;
                    for (var i = 1; i <= 4 && after; i++)
                        after = !GetModule(modules, rows, outer, start + 6 + i);
                    if (before || after)
                        score += 40;
                }
            }
            return score;
        }

        private static bool GetModule(bool[,] modules, bool rows, int outer, int index)
        {
            return rows ? modules[outer, index] : modules[index, outer];
        }

        private static bool IsFinderLike(bool[,] modules, bool rows, int outer, int start)
        {
            return GetModule(modules, rows, outer, start) &&
                   !GetModule(modules, rows, outer, start + 1) &&
                   GetModule(modules, rows, outer, start + 2) &&
                   GetModule(modules, rows, outer, start + 3) &&
                   GetModule(modules, rows, outer, start + 4) &&
                   !GetModule(modules, rows, outer, start + 5) &&
                   GetModule(modules, rows, outer, start + 6);
        }
    }
}
