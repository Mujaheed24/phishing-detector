# Official AWS Lambda base image, x86_64 (matches the deployed function's architecture).
FROM public.ecr.aws/lambda/python:3.12

COPY requirements.txt ${LAMBDA_TASK_ROOT}/
RUN pip install --no-cache-dir -r ${LAMBDA_TASK_ROOT}/requirements.txt

# Code only. The model is NOT baked into the image: it is downloaded from S3 and its
# SHA-256 is verified against the MODEL_SHA256 environment variable.
COPY phishing_detector ${LAMBDA_TASK_ROOT}/phishing_detector
COPY app.py ${LAMBDA_TASK_ROOT}/

CMD ["app.handler"]
