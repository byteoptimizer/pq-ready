resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08" # pq-expect: cloud.aws-elb-policy=high
}

resource "aws_lb_listener" "https_pq" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
