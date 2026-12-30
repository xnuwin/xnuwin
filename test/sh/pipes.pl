# pipes: one set to not wait never waits, each ends with its writers, and a file number is 32 bits wide:  perl pipes.pl
# (perl's sysread is the plain read call)
use strict; use Fcntl; use Errno; use Time::HiRes qw(time sleep); $| = 1; my $bad = 0;
sub is { my ($w, $g, $x) = @_; $bad++ if $g ne $x; print(($g eq $x ? "ok  " : "FAIL"), " $w: $g", ($g ne $x ? " (want $x)" : ""), "\n"); }
sub rd { my ($h, $n) = @_; my $s; my $t = time; local $SIG{ALRM} = sub { die "waited\n" }; my $r = eval { alarm 2; my $r = sysread($h, $s, $n); alarm 0; defined $r ? ($r ? $s : "eof") : $!{EAGAIN} ? "again" : "error $!" }; alarm 0; $r // "waited" }
sub nb { fcntl($_[0], F_SETFL, fcntl($_[0], F_GETFL, 0) | O_NONBLOCK) or die }
pipe(my $r, my $w); nb($r);
is("empty", rd($r, 3), "again"); syswrite $w, "12345"; is("part", rd($r, 3), "123"); is("rest", rd($r, 3), "45"); is("empty again", rd($r, 3), "again");
my $p = fork // die; if (!$p) { close $r; syswrite $w, "hello"; sleep 1.5; exec "/usr/bin/true" } close $w; sleep 0.8;
is("child's", rd($r, 32), "hello"); is("child alive", rd($r, 27), "again"); waitpid $p, 0; is("after its end", rd($r, 27), "eof");
my @c = map { pipe(my $a, my $b); nb($a); my $p = fork // die; if (!$p) { open STDOUT, ">&", $b; exec "/bin/sh", "-c", "printf $_; sleep 0.$_" } close $b; [$a, $p] } 1 .. 5;
my $got = join " ", map { my $s = ""; my $t = time; while (time - $t < 6) { my $x = rd($_->[0], 3); if ($x eq "again") { sleep 0.05; next } $s .= $x; last if $x eq "eof" or $x eq "waited" } $s } @c;
is("five at once", $got, "1eof 2eof 3eof 4eof 5eof"); waitpid $_->[1], 0 for @c;
# a file number is an int: what a caller leaves in the register's upper half does not count (as Rust's close leaves it)
{ no warnings; pipe(my $a, my $b); nb($a); my $r = syscall(6, 0xb00000000 + fileno($b)); is("close with a full register", $r, 0); is("the pipe ended", rd($a, 3), "eof"); }
print $bad ? "$bad FAILED\n" : "all ok\n";
