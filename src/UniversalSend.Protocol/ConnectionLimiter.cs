using System;
using System.Collections.Generic;
using System.Net;

namespace UniversalSend.Models.Protocol
{
    public sealed class ConnectionLimiter
    {
        private readonly object _gate = new object();
        private readonly int _maxTotal;
        private readonly int _maxPerIp;
        private readonly Dictionary<string, int> _perIp = new Dictionary<string, int>(StringComparer.Ordinal);
        private int _total;

        public ConnectionLimiter(int maxTotal, int maxPerIp)
        {
            if (maxTotal <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxTotal));
            if (maxPerIp <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxPerIp));
            _maxTotal = maxTotal;
            _maxPerIp = maxPerIp;
        }

        public int Total
        {
            get { lock (_gate) { return _total; } }
        }

        public ConnectionLease TryAcquire(IPAddress address)
        {
            var normalized = Normalize(address);
            var countedIp = normalized != null && !IPAddress.IsLoopback(normalized) ? normalized.ToString() : null;
            lock (_gate)
            {
                if (_total >= _maxTotal)
                    return null;
                if (countedIp != null)
                {
                    int count;
                    _perIp.TryGetValue(countedIp, out count);
                    if (count >= _maxPerIp)
                        return null;
                    _perIp[countedIp] = count + 1;
                }
                _total++;
                return new ConnectionLease(this, countedIp);
            }
        }

        private void Release(string countedIp)
        {
            lock (_gate)
            {
                if (_total > 0)
                    _total--;
                if (countedIp == null)
                    return;
                int count;
                if (_perIp.TryGetValue(countedIp, out count))
                {
                    if (count <= 1)
                        _perIp.Remove(countedIp);
                    else
                        _perIp[countedIp] = count - 1;
                }
            }
        }

        private static IPAddress Normalize(IPAddress address)
        {
            if (address == null)
                return null;
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        public sealed class ConnectionLease : IDisposable
        {
            private ConnectionLimiter _owner;
            private readonly string _countedIp;

            internal ConnectionLease(ConnectionLimiter owner, string countedIp)
            {
                _owner = owner;
                _countedIp = countedIp;
            }

            public void Dispose()
            {
                var owner = System.Threading.Interlocked.Exchange(ref _owner, null);
                if (owner != null)
                    owner.Release(_countedIp);
            }
        }
    }
}
