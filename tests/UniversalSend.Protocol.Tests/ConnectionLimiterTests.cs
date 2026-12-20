using System.Net;
using UniversalSend.Models.Protocol;
using Xunit;

namespace UniversalSend.Protocol.Tests
{
    public class ConnectionLimiterTests
    {
        [Fact]
        public void Per_ip_limit_rejects_extra_connections_and_recovers_after_release()
        {
            var limiter = new ConnectionLimiter(8, 2);
            var first = limiter.TryAcquire(IPAddress.Parse("192.168.1.10"));
            var second = limiter.TryAcquire(IPAddress.Parse("192.168.1.10"));

            Assert.NotNull(first);
            Assert.NotNull(second);
            Assert.Null(limiter.TryAcquire(IPAddress.Parse("192.168.1.10")));
            var other = limiter.TryAcquire(IPAddress.Parse("192.168.1.11"));
            Assert.NotNull(other);

            first.Dispose();
            var again = limiter.TryAcquire(IPAddress.Parse("192.168.1.10"));
            Assert.NotNull(again);

            second.Dispose();
            again.Dispose();
            other.Dispose();
            Assert.Equal(0, limiter.Total);
        }

        [Fact]
        public void Loopback_counts_only_toward_the_total_limit()
        {
            var limiter = new ConnectionLimiter(3, 1);
            var first = limiter.TryAcquire(IPAddress.Loopback);
            var second = limiter.TryAcquire(IPAddress.Loopback);
            var third = limiter.TryAcquire(IPAddress.Loopback);

            Assert.NotNull(first);
            Assert.NotNull(second);
            Assert.NotNull(third);
            Assert.Null(limiter.TryAcquire(IPAddress.Loopback));

            first.Dispose();
            var again = limiter.TryAcquire(IPAddress.Loopback);
            Assert.NotNull(again);
            second.Dispose();
            third.Dispose();
            again.Dispose();
            Assert.Equal(0, limiter.Total);
        }

        [Fact]
        public void IPv4_mapped_address_uses_the_same_peer_bucket_as_ipv4()
        {
            var limiter = new ConnectionLimiter(8, 1);
            var first = limiter.TryAcquire(IPAddress.Parse("192.168.1.20"));
            Assert.NotNull(first);
            Assert.Null(limiter.TryAcquire(IPAddress.Parse("::ffff:192.168.1.20")));
            first.Dispose();
            Assert.NotNull(limiter.TryAcquire(IPAddress.Parse("::ffff:192.168.1.20")));
        }

        [Fact]
        public void Releasing_a_lease_twice_does_not_corrupt_counts()
        {
            var limiter = new ConnectionLimiter(2, 2);
            var lease = limiter.TryAcquire(IPAddress.Parse("10.0.0.2"));
            lease.Dispose();
            lease.Dispose();
            Assert.Equal(0, limiter.Total);
            var first = limiter.TryAcquire(IPAddress.Parse("10.0.0.2"));
            var second = limiter.TryAcquire(IPAddress.Parse("10.0.0.2"));
            Assert.NotNull(first);
            Assert.NotNull(second);
            first.Dispose();
            second.Dispose();
        }
    }
}
