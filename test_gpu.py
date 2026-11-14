
import torch

print("PyTorch version:", torch.__version__)
print("CUDA available:", torch.cuda.is_available())

if torch.cuda.is_available():

    print("GPU:", torch.cuda.get_device_name(0))

    # Create two matrices directly on the GPU
    a = torch.randn(1000, 1000, device="cuda")
    b = torch.randn(1000, 1000, device="cuda")

    # Matrix multiplication
    c = torch.matmul(a, b)

    print("Result device:", c.device)
    print("Result shape:", c.shape)
    print("GPU computation successful!")

else:
    print("GPU unavailable. CPU can still be used.")
