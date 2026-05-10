# 1. Use the official AWS base image for Python 3.9 Lambda functions
FROM public.ecr.aws/lambda/python:3.9

# 2. Set the working directory inside the container
WORKDIR ${LAMBDA_TASK_ROOT}

# 3. Copy the requirements file and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 4. Copy your application files into the container
COPY app.py .
COPY phishing_model.pkl .

# 5. Set the command to run your handler function
# This tells Lambda to execute the "handler" function in the "app.py" file.
CMD [ "app.handler" ]